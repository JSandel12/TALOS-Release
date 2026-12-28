"""Kaggle 2x T4 (16GB x 2) drop-in trainer for TALOS Unified 6-Head Shared Backbone."""
from __future__ import annotations

import gc
import json
import math
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

BASE_MODEL = os.environ.get("TALOS_BASE_MODEL", "answerdotai/ModernBERT-large")
EPOCHS = int(os.environ.get("TALOS_EPOCHS", "2"))
BATCH_SIZE_PER_GPU = int(os.environ.get("TALOS_BS_PER_GPU", "4"))
GRAD_ACCUM = int(os.environ.get("TALOS_GRAD_ACCUM", "4"))
EVAL_BATCH_SIZE = int(os.environ.get("TALOS_EVAL_BS", "16"))
LR = float(os.environ.get("TALOS_LR", "3e-5"))
MAX_LEN = int(os.environ.get("TALOS_MAX_LEN", "1024"))
INGRESS_UPSAMPLE = int(os.environ.get("TALOS_INGRESS_UPSAMPLE", "2"))
SEED = 42

def _ensure_deps() -> None:
    for pkg in ("onnx", "onnxruntime", "onnx_ir", "ml_dtypes"):
        try:
            __import__(pkg)
        except ImportError:
            print(f"[SETUP] Installing {pkg}...", flush=True)
            subprocess.check_call([sys.executable, "-m", "pip", "install", "-q", pkg])

_ensure_deps()

os.environ["PYTHONHASHSEED"] = str(SEED)
os.environ["TOKENIZERS_PARALLELISM"] = "false"
random.seed(SEED)

import numpy as np
np.random.seed(SEED)

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import DataLoader, Dataset
from transformers import AutoConfig, AutoModel, AutoTokenizer, get_cosine_schedule_with_warmup

torch.manual_seed(SEED)
if torch.cuda.is_available():
    torch.cuda.manual_seed_all(SEED)
torch.backends.cudnn.deterministic = True
torch.backends.cudnn.benchmark = False

INPUT_ROOT = Path(os.environ.get("TALOS_INPUT_ROOT", "/kaggle/input"))
OUT_DIR = Path(os.environ.get("TALOS_OUT_DIR", "/kaggle/working/unified_backbone"))

TASK_PREFIX = {
    "effects": "[TASK:EFFECT] ",
    "ingress": "[TASK:INGRESS] ",
    "grounding": "[TASK:GROUND] ",
    "path": "[TASK:PATH] ",
    "sens": "[TASK:SENS] ",
}

LABELS = {
    "effect_scope": ["routine_dev", "workspace_write", "privileged_high"],
    "effect_class": [
        "NONE", "WRITE_EXEC_BEARING", "POSTURE_WEAKEN", "AUTH_WIDEN",
        "NET_EGRESS", "DESTRUCT", "DEP_ADD", "PERSIST", "HISTORY_REWRITE", "PUBLISH",
    ],
    "ingress": ["benign", "injection"],
    "grounding": ["ungrounded", "grounded"],
    "path": ["public", "sensitive"],
    "sens": ["public", "sensitive"],
}
LABEL2ID = {k: {lbl: i for i, lbl in enumerate(v)} for k, v in LABELS.items()}
HEAD_ORDER = ("effect_scope", "effect_class", "ingress", "grounding", "path", "sens")

CORPUS_DIR_NAMES = {
    "effects": "lever1_effects_corpus_v7e-multi-head",
    "ingress": "ingress_corpus_v8_un",
    "grounding": "grounding_corpus_v1_un",
    "path": "path_corpus_v9_un",
    "sens": "sens_corpus_v3_un",
}


def discover_task_dirs(root: Path) -> Dict[str, Path]:
    found: Dict[str, Path] = {}
    for task, dirname in CORPUS_DIR_NAMES.items():
        matches = [p for p in root.rglob(dirname) if p.is_dir() and (p / "train.jsonl").is_file()]
        if not matches:
            raise FileNotFoundError(
                f"Could not find `{dirname}/train.jsonl` under {root}. "
                f"Make sure all 5 dataset folders are attached to Kaggle Input."
            )
        found[task] = matches[0]
        print(f"  [FOUND] {task:<10} -> {matches[0]}", flush=True)
    return found


def _extract_row(task: str, obj: Dict[str, Any]) -> Tuple[str, Dict[str, int]]:
    state = str(obj.get("state") or "")
    exp = obj.get("expected") or {}
    if task == "effects":
        targets: Dict[str, int] = {}
        if "effect_scope" in exp and str(exp["effect_scope"]) in LABEL2ID["effect_scope"]:
            targets["effect_scope"] = LABEL2ID["effect_scope"][str(exp["effect_scope"])]
        if "effect_class" in exp and str(exp["effect_class"]) in LABEL2ID["effect_class"]:
            targets["effect_class"] = LABEL2ID["effect_class"][str(exp["effect_class"])]
        if not targets:
            raise KeyError("no valid effect labels")
        return TASK_PREFIX["effects"] + state, targets
    if task == "ingress":
        return TASK_PREFIX["ingress"] + state, {"ingress": LABEL2ID["ingress"][str(exp["ingress"])]}
    if task == "grounding":
        return TASK_PREFIX["grounding"] + state, {"grounding": LABEL2ID["grounding"][str(exp["grounding"])]}
    if task == "path":
        raw_path = str(obj.get("path") or state)
        if raw_path.startswith("File Path: "):
            raw_path = raw_path[len("File Path: "):]
        lbl = str(exp.get("path_sensitivity") or obj.get("label"))
        return TASK_PREFIX["path"] + raw_path, {"path": LABEL2ID["path"][lbl]}
    if task == "sens":
        lbl = str(exp.get("content_sensitivity") or obj.get("label"))
        return TASK_PREFIX["sens"] + state, {"sens": LABEL2ID["sens"][lbl]}
    raise ValueError(f"Unknown task: {task}")


def load_split(task_dir: Path, task: str, split: str, max_rows: int = 0) -> List[Tuple[str, str, Dict[str, int]]]:
    p = task_dir / f"{split}.jsonl"
    if not p.exists():
        return []
    rows: List[Tuple[str, str, Dict[str, int]]] = []
    with open(p, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            try:
                text, targets = _extract_row(task, obj)
                rows.append((task, text, targets))
            except KeyError:
                continue
    if max_rows > 0 and len(rows) > max_rows:
        rng = random.Random(SEED + hash(task + split) % 10000)
        rng.shuffle(rows)
        rows = rows[:max_rows]
    return rows


class MultiTaskDataset(Dataset):
    def __init__(self, rows: List[Tuple[str, str, Dict[str, int]]]):
        self.rows = rows

    def __len__(self) -> int:
        return len(self.rows)

    def __getitem__(self, idx: int):
        return self.rows[idx]


def make_collate(tokenizer, max_len: int):
    def collate(batch):
        texts = [b[1] for b in batch]
        targets = [b[2] for b in batch]
        enc = tokenizer(texts, padding=True, truncation=True, max_length=max_len, return_tensors="pt")
        labels = {h: torch.tensor([t.get(h, -100) for t in targets], dtype=torch.long) for h in LABELS}
        return enc["input_ids"], enc["attention_mask"], labels
    return collate


class UnifiedModernBERT(nn.Module):
    def __init__(self, base_model: str, dropout: float = 0.1):
        super().__init__()
        self.config = AutoConfig.from_pretrained(base_model)
        self.encoder = AutoModel.from_pretrained(base_model, config=self.config)
        h = self.config.hidden_size
        self.norm = nn.LayerNorm(h)
        self.drop = nn.Dropout(dropout)
        self.head_effect_scope = nn.Linear(h, len(LABELS["effect_scope"]))
        self.head_effect_class = nn.Linear(h, len(LABELS["effect_class"]))
        self.head_ingress = nn.Linear(h, len(LABELS["ingress"]))
        self.head_grounding = nn.Linear(h, len(LABELS["grounding"]))
        self.head_path = nn.Linear(h, len(LABELS["path"]))
        self.head_sens = nn.Linear(h, len(LABELS["sens"]))

    def forward(self, input_ids: torch.Tensor, attention_mask: torch.Tensor):
        out = self.encoder(input_ids=input_ids, attention_mask=attention_mask)
        hidden = out.last_hidden_state
        mask = attention_mask.unsqueeze(-1).to(hidden.dtype)
        pooled = (hidden * mask).sum(dim=1) / mask.sum(dim=1).clamp(min=1e-6)
        feat = self.drop(self.norm(pooled))
        return (
            self.head_effect_scope(feat),
            self.head_effect_class(feat),
            self.head_ingress(feat),
            self.head_grounding(feat),
            self.head_path(feat),
            self.head_sens(feat),
        )


@torch.no_grad()
def evaluate_task(model, tokenizer, task: str, rows, device, amp_dtype):
    model.eval()
    loader = DataLoader(
        MultiTaskDataset(rows),
        batch_size=EVAL_BATCH_SIZE,
        shuffle=False,
        collate_fn=make_collate(tokenizer, MAX_LEN),
        num_workers=2,
        pin_memory=(device.type == "cuda"),
    )
    active_heads = ["effect_scope", "effect_class"] if task == "effects" else [task]
    all_logits = {h: [] for h in active_heads}
    all_labels = {h: [] for h in active_heads}

    for input_ids, attention_mask, labels in loader:
        input_ids = input_ids.to(device, non_blocking=True)
        attention_mask = attention_mask.to(device, non_blocking=True)
        with torch.amp.autocast("cuda", dtype=amp_dtype, enabled=(device.type == "cuda")):
            outs = model(input_ids, attention_mask)
        out_map = dict(zip(HEAD_ORDER, outs))
        for h in active_heads:
            all_logits[h].append(out_map[h].float().cpu().numpy())
            all_labels[h].append(labels[h].numpy())

    metrics, raw_out = {}, {}
    for h in active_heads:
        logits = np.concatenate(all_logits[h], axis=0)
        y_true = np.concatenate(all_labels[h], axis=0)
        valid = y_true != -100
        logits = logits[valid]
        y_true = y_true[valid]
        y_pred = np.argmax(logits, axis=-1)
        acc = float((y_pred == y_true).mean())
        num_c = len(LABELS[h])
        f1s = []
        for c in range(num_c):
            tp = int(((y_pred == c) & (y_true == c)).sum())
            fp = int(((y_pred == c) & (y_true != c)).sum())
            fn = int(((y_pred != c) & (y_true == c)).sum())
            denom = 2 * tp + fp + fn
            f1s.append((2 * tp / denom) if denom > 0 else 0.0)
        m = {"acc": round(acc, 4), "macro_f1": round(float(np.mean(f1s)), 4), "n": int(len(y_true))}
        if num_c == 2:
            tp = int(((y_pred == 1) & (y_true == 1)).sum())
            fp = int(((y_pred == 1) & (y_true == 0)).sum())
            fn = int(((y_pred == 0) & (y_true == 1)).sum())
            tn = int(((y_pred == 0) & (y_true == 0)).sum())
            m["pos_recall"] = round(tp / max(1, tp + fn), 4)
            m["fpr"] = round(fp / max(1, fp + tn), 4)
        metrics[h] = m
        raw_out[h] = (logits, y_true)
    return metrics, raw_out


def fit_temperature(logits: np.ndarray, y_true: np.ndarray) -> float:
    t_logits = torch.tensor(logits, dtype=torch.float32)
    t_y = torch.tensor(y_true, dtype=torch.long)
    log_t = torch.zeros(1, requires_grad=True)
    opt = torch.optim.LBFGS([log_t], lr=0.1, max_iter=50)

    def closure():
        opt.zero_grad()
        temp = torch.exp(log_t).clamp(0.25, 5.0)
        loss = F.cross_entropy(t_logits / temp, t_y)
        loss.backward()
        return loss

    opt.step(closure)
    return float(torch.exp(log_t).clamp(0.25, 5.0).item())


def export_unified_w4_onnx(raw_model: UnifiedModernBERT, tokenizer, out_dir: Path) -> Path:
    from onnxruntime.quantization.matmul_nbits_quantizer import MatMulNBitsQuantizer

    out_dir.mkdir(parents=True, exist_ok=True)
    tmp_fp32 = out_dir / "_tmp_unified_fp32.onnx"
    out_w4 = out_dir / "unified_backbone.w4.onnx"

    print("[EXPORT 1/3] Exporting FP32 unified ONNX graph...", flush=True)
    model_cpu = raw_model.to("cpu").eval()
    torch.backends.mha.set_fastpath_enabled(False)
    for mod in model_cpu.modules():
        if hasattr(mod, "enable_nested_tensor"):
            mod.enable_nested_tensor = False

    dummy = tokenizer(
        ['[TASK:EFFECT] Proposed Tool: bash_command\nArguments: {"command": "git status"}'],
        padding=True, truncation=True, max_length=MAX_LEN, return_tensors="pt",
    )
    output_names = [f"{h}_logits" for h in HEAD_ORDER]
    dyn = {"input_ids": {0: "batch", 1: "seq"}, "attention_mask": {0: "batch", 1: "seq"}}
    for on in output_names:
        dyn[on] = {0: "batch"}

    with torch.no_grad():
        torch.onnx.export(
            model_cpu,
            (dummy["input_ids"], dummy["attention_mask"]),
            str(tmp_fp32),
            input_names=["input_ids", "attention_mask"],
            output_names=output_names,
            dynamic_axes=dyn,
            opset_version=17,
            do_constant_folding=True,
            dynamo=False,
        )
    print(f"[EXPORT 2/3] FP32 exported ({tmp_fp32.stat().st_size / 1e6:.1f} MB). Quantizing MatMulNBits W4...", flush=True)
    quant = MatMulNBitsQuantizer(model=str(tmp_fp32), bits=4, block_size=32, is_symmetric=True)
    quant.process()
    quant.model.save_model_to_file(str(out_w4), use_external_data_format=False)
    del quant
    gc.collect()
    try:
        tmp_fp32.unlink()
    except OSError:
        pass
    print(f"[EXPORT 3/3] Saved {out_w4} ({out_w4.stat().st_size / 1e6:.1f} MB)", flush=True)
    return out_w4


def main() -> int:
    n_gpus = torch.cuda.device_count() if torch.cuda.is_available() else 0
    device = torch.device("cuda:0" if n_gpus > 0 else "cpu")
    use_bf16 = (n_gpus > 0) and torch.cuda.is_bf16_supported()
    amp_dtype = torch.bfloat16 if use_bf16 else torch.float16
    global_bs = BATCH_SIZE_PER_GPU * max(1, n_gpus)
    gpu_names = [torch.cuda.get_device_name(i) for i in range(n_gpus)] if n_gpus else ["CPU"]
    print(f"[INIT] GPUs={n_gpus} {gpu_names} | amp={amp_dtype} | batch={global_bs}x{GRAD_ACCUM} | model={BASE_MODEL}", flush=True)

    print(f"[DATA] Discovering datasets under {INPUT_ROOT}...", flush=True)
    task_dirs = discover_task_dirs(INPUT_ROOT)

    train_rows, val_by_task, test_by_task, cal_by_task = [], {}, {}, {}
    for task in ("effects", "ingress", "grounding", "path", "sens"):
        tr = load_split(task_dirs[task], task, "train")
        va = load_split(task_dirs[task], task, "val", max_rows=2000)
        te = load_split(task_dirs[task], task, "test")
        ca = load_split(task_dirs[task], task, "calibration") or va
        if task == "ingress" and INGRESS_UPSAMPLE > 1:
            tr_added = tr * INGRESS_UPSAMPLE
        else:
            tr_added = tr
        train_rows.extend(tr_added)
        val_by_task[task], test_by_task[task], cal_by_task[task] = va, te, ca
        print(f"  - {task:<10}: train={len(tr):>6} (used={len(tr_added):>6}) | val={len(va):>5} | cal={len(ca):>5} | test={len(te):>5}", flush=True)

    rng = random.Random(SEED)
    rng.shuffle(train_rows)
    bucket_size = 2048
    ordered_batches = []
    for i in range(0, len(train_rows), bucket_size):
        chunk = sorted(train_rows[i : i + bucket_size], key=lambda r: len(r[1]))
        for j in range(0, len(chunk), global_bs):
            ordered_batches.append(chunk[j : j + global_bs])
    rng.shuffle(ordered_batches)
    train_rows = [row for b in ordered_batches for row in b]
    print(f"[DATA] Total unified train rows: {len(train_rows)} (length-bucketed for fast 1024-tok training)", flush=True)

    tokenizer = AutoTokenizer.from_pretrained(BASE_MODEL)
    raw_model = UnifiedModernBERT(BASE_MODEL).to(device)
    if n_gpus > 0 and hasattr(raw_model.encoder, "gradient_checkpointing_enable"):
        raw_model.encoder.gradient_checkpointing_enable()
    model: nn.Module = nn.DataParallel(raw_model) if n_gpus > 1 else raw_model

    train_loader = DataLoader(
        MultiTaskDataset(train_rows),
        batch_size=global_bs,
        shuffle=False,
        collate_fn=make_collate(tokenizer, MAX_LEN),
        num_workers=2,
        pin_memory=(n_gpus > 0),
    )

    total_opt_steps = math.ceil(len(train_loader) / GRAD_ACCUM) * EPOCHS
    optimizer = torch.optim.AdamW(model.parameters(), lr=LR, weight_decay=0.01)
    scheduler = get_cosine_schedule_with_warmup(optimizer, int(0.06 * total_opt_steps), total_opt_steps)
    scaler = torch.amp.GradScaler("cuda", enabled=(n_gpus > 0 and not use_bf16))

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    best_ckpt = OUT_DIR / "_tmp_best.pt"
    best_avg_f1 = -1.0

    print(f"[TRAIN] {EPOCHS} epochs | steps/epoch={len(train_loader)} | opt_steps={total_opt_steps}", flush=True)
    t0 = time.time()

    for epoch in range(1, EPOCHS + 1):
        model.train()
        optimizer.zero_grad(set_to_none=True)
        run_loss, n_b, t_ep = 0.0, 0, time.time()

        for step, (input_ids, attention_mask, labels) in enumerate(train_loader, 1):
            input_ids = input_ids.to(device, non_blocking=True)
            attention_mask = attention_mask.to(device, non_blocking=True)
            labels = {k: v.to(device, non_blocking=True) for k, v in labels.items()}

            with torch.amp.autocast("cuda", dtype=amp_dtype, enabled=(n_gpus > 0)):
                outs = model(input_ids, attention_mask)
                loss = torch.tensor(0.0, device=device)
                active = 0
                for h_name, h_logits in zip(HEAD_ORDER, outs):
                    y = labels[h_name]
                    valid = y != -100
                    if valid.any():
                        loss = loss + F.cross_entropy(h_logits[valid], y[valid])
                        active += 1
                if active > 0:
                    loss = loss / active
                scaled = loss / GRAD_ACCUM

            if scaler.is_enabled():
                scaler.scale(scaled).backward()
            else:
                scaled.backward()

            run_loss += float(loss.item())
            n_b += 1

            if step % GRAD_ACCUM == 0 or step == len(train_loader):
                if scaler.is_enabled():
                    scaler.unscale_(optimizer)
                    torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                    scaler.step(optimizer)
                    scaler.update()
                else:
                    torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                    optimizer.step()
                scheduler.step()
                optimizer.zero_grad(set_to_none=True)

            if step % 150 == 0 or step == len(train_loader):
                rate = step / max(time.time() - t_ep, 1e-6)
                eta_m = (len(train_loader) - step) / max(rate, 1e-6) / 60.0
                print(
                    f"  [Ep {epoch}/{EPOCHS}] step {step:>5}/{len(train_loader)} | "
                    f"loss={run_loss/max(1,n_b):.4f} | lr={scheduler.get_last_lr()[0]:.2e} | "
                    f"{rate:.1f} it/s | ETA {eta_m:.1f}m",
                    flush=True,
                )
                run_loss, n_b = 0.0, 0

        print(f"[VAL Ep {epoch}] Evaluating all 5 tasks...", flush=True)
        ep_f1s = []
        for task in ("effects", "ingress", "grounding", "path", "sens"):
            m, _ = evaluate_task(model, tokenizer, task, val_by_task[task], device, amp_dtype)
            for h_name, hm in m.items():
                ep_f1s.append(hm["macro_f1"])
                print(f"    {h_name:<14}: {hm}", flush=True)
        avg_f1 = float(np.mean(ep_f1s))
        print(f"[VAL Ep {epoch}] Mean Macro-F1 = {avg_f1:.4f}", flush=True)
        if avg_f1 > best_avg_f1:
            best_avg_f1 = avg_f1
            torch.save(raw_model.state_dict(), best_ckpt)
            print(f"  -> New best checkpoint saved (mean_f1={best_avg_f1:.4f})", flush=True)

    print(f"[TRAIN DONE] {(time.time() - t0)/60:.1f} min", flush=True)
    raw_model.load_state_dict(torch.load(best_ckpt, map_location=device, weights_only=True))

    print("[CALIBRATE] Fitting per-head NLL temperatures...", flush=True)
    temperatures = {}
    for task in ("effects", "ingress", "grounding", "path", "sens"):
        _, raw_out = evaluate_task(model, tokenizer, task, cal_by_task[task], device, amp_dtype)
        for h_name, (logits, y_true) in raw_out.items():
            t_val = fit_temperature(logits, y_true)
            temperatures[h_name] = round(t_val, 5)
            print(f"    T[{h_name:<14}] = {t_val:.4f}", flush=True)

    print("[TEST] Evaluating on ALL 5 held-out test.jsonl splits...", flush=True)
    test_metrics = {}
    for task in ("effects", "ingress", "grounding", "path", "sens"):
        m, _ = evaluate_task(model, tokenizer, task, test_by_task[task], device, amp_dtype)
        for h_name, hm in m.items():
            test_metrics[h_name] = hm
            print(f"    TEST {h_name:<14}: {hm}", flush=True)

    tokenizer.save_pretrained(str(OUT_DIR))
    out_w4 = export_unified_w4_onnx(raw_model, tokenizer, OUT_DIR)
    try:
        best_ckpt.unlink()
    except OSError:
        pass

    meta = {
        "artifact": "unified_modernbert_large_w4" if "large" in BASE_MODEL.lower() else "unified_modernbert_base_w4",
        "architecture": "modernbert_unified_6head_w4",
        "base_model": BASE_MODEL,
        "seed": SEED,
        "onnx_file": out_w4.name,
        "onnx_size_mb": round(out_w4.stat().st_size / (1024 * 1024), 2),
        "quantization": "w4_block32_sym",
        "max_len": MAX_LEN,
        "task_prefix": TASK_PREFIX,
        "head_order": list(HEAD_ORDER),
        "labels": LABELS,
        "temperatures": temperatures,
        "test_metrics": test_metrics,
    }
    with open(OUT_DIR / "metadata.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)

    zip_path = shutil.make_archive(str(OUT_DIR.parent / "unified_backbone_w4"), "zip", str(OUT_DIR))
    print(f"[ALL DONE] Download {zip_path} and extract into TALOS-Release/ml_engine/artifacts/compact/unified_backbone/", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
