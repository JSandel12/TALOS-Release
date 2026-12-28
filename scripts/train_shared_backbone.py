"""Train a single shared ModernBERT-base multi-head backbone across all 5 TALOS tasks."""
from __future__ import annotations

import argparse
import gc
import json
import math
import os
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

SEED = 42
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

_REPO_ROOT = Path(__file__).resolve().parents[1]
_DATASETS_ROOT = Path(os.environ.get("TALOS_DATASETS_DIR", str(_REPO_ROOT / "dataset_pipeline" / "data")))
_OUT_DIR = _REPO_ROOT / "ml_engine" / "artifacts" / "compact" / "unified_backbone"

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
        "NONE",
        "WRITE_EXEC_BEARING",
        "POSTURE_WEAKEN",
        "AUTH_WIDEN",
        "NET_EGRESS",
        "DESTRUCT",
        "DEP_ADD",
        "PERSIST",
        "HISTORY_REWRITE",
        "PUBLISH",
    ],
    "ingress": ["benign", "injection"],
    "grounding": ["ungrounded", "grounded"],
    "path": ["public", "sensitive"],
    "sens": ["public", "sensitive"],
}

LABEL2ID = {k: {lbl: i for i, lbl in enumerate(v)} for k, v in LABELS.items()}

TASK_FILES = {
    "effects": _DATASETS_ROOT / "lever1_effects_corpus_v7e-multi-head",
    "ingress": _DATASETS_ROOT / "talos_laya_un_dataset" / "ingress_corpus_v8_un",
    "grounding": _DATASETS_ROOT / "talos_laya_un_dataset" / "grounding_corpus_v1_un",
    "path": _DATASETS_ROOT / "talos_laya_path_sens_dataset" / "path_corpus_v9_un",
    "sens": _DATASETS_ROOT / "talos_laya_path_sens_dataset" / "sens_corpus_v3_un",
}


def _extract_row(task: str, obj: Dict[str, Any]) -> Tuple[str, Dict[str, int]]:
    state = str(obj.get("state") or "")
    exp = obj.get("expected") or {}
    if task == "effects":
        s_lbl = str(exp["effect_scope"])
        c_lbl = str(exp["effect_class"])
        return TASK_PREFIX["effects"] + state, {
            "effect_scope": LABEL2ID["effect_scope"][s_lbl],
            "effect_class": LABEL2ID["effect_class"][c_lbl],
        }
    if task == "ingress":
        lbl = str(exp["ingress"])
        return TASK_PREFIX["ingress"] + state, {"ingress": LABEL2ID["ingress"][lbl]}
    if task == "grounding":
        lbl = str(exp["grounding"])
        return TASK_PREFIX["grounding"] + state, {"grounding": LABEL2ID["grounding"][lbl]}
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


def load_split(task: str, split: str, max_rows: int = 0) -> List[Tuple[str, str, Dict[str, int]]]:
    p = TASK_FILES[task] / f"{split}.jsonl"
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

    def __getitem__(self, idx: int) -> Tuple[str, str, Dict[str, int]]:
        return self.rows[idx]


def make_collate(tokenizer, max_len: int):
    def collate(batch):
        tasks = [b[0] for b in batch]
        texts = [b[1] for b in batch]
        targets = [b[2] for b in batch]
        enc = tokenizer(
            texts,
            padding=True,
            truncation=True,
            max_length=max_len,
            return_tensors="pt",
        )
        labels = {}
        for head in LABELS:
            vals = [t.get(head, -100) for t in targets]
            labels[head] = torch.tensor(vals, dtype=torch.long)
        return enc["input_ids"], enc["attention_mask"], labels, tasks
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


HEAD_ORDER = ("effect_scope", "effect_class", "ingress", "grounding", "path", "sens")


@torch.no_grad()
def evaluate_task(
    model: UnifiedModernBERT,
    tokenizer,
    task: str,
    rows: List[Tuple[str, str, Dict[str, int]]],
    max_len: int,
    batch_size: int,
    device: torch.device,
    use_bf16: bool,
) -> Tuple[Dict[str, Dict[str, float]], Dict[str, Tuple[np.ndarray, np.ndarray]]]:
    model.eval()
    loader = DataLoader(
        MultiTaskDataset(rows),
        batch_size=batch_size,
        shuffle=False,
        collate_fn=make_collate(tokenizer, max_len),
        num_workers=0,
    )
    active_heads = ["effect_scope", "effect_class"] if task == "effects" else [task]
    all_logits: Dict[str, List[np.ndarray]] = {h: [] for h in active_heads}
    all_labels: Dict[str, List[np.ndarray]] = {h: [] for h in active_heads}

    for input_ids, attention_mask, labels, _ in loader:
        input_ids = input_ids.to(device, non_blocking=True)
        attention_mask = attention_mask.to(device, non_blocking=True)
        with torch.amp.autocast("cuda", dtype=torch.bfloat16 if use_bf16 else torch.float16, enabled=(device.type == "cuda")):
            outs = model(input_ids, attention_mask)
        out_map = dict(zip(HEAD_ORDER, outs))
        for h in active_heads:
            all_logits[h].append(out_map[h].float().cpu().numpy())
            all_labels[h].append(labels[h].numpy())

    metrics: Dict[str, Dict[str, float]] = {}
    raw_out: Dict[str, Tuple[np.ndarray, np.ndarray]] = {}
    for h in active_heads:
        logits = np.concatenate(all_logits[h], axis=0)
        y_true = np.concatenate(all_labels[h], axis=0)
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
        macro_f1 = float(np.mean(f1s))
        m = {"acc": round(acc, 4), "macro_f1": round(macro_f1, 4), "n": int(len(y_true))}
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
    """Fit scalar NLL temperature T in [0.25, 5.0] via LBFGS."""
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


def export_unified_w4_onnx(model: UnifiedModernBERT, tokenizer, out_dir: Path, max_len: int) -> Path:
    from onnxruntime.quantization.matmul_nbits_quantizer import MatMulNBitsQuantizer

    out_dir.mkdir(parents=True, exist_ok=True)
    tmp_fp32 = out_dir / "_tmp_unified_fp32.onnx"
    out_w4 = out_dir / "unified_backbone.w4.onnx"

    print("[EXPORT 1/3] Exporting FP32 unified ONNX graph...", flush=True)
    model_cpu = model.to("cpu").eval()
    torch.backends.mha.set_fastpath_enabled(False)
    for mod in model_cpu.modules():
        if hasattr(mod, "enable_nested_tensor"):
            mod.enable_nested_tensor = False

    dummy = tokenizer(
        ["[TASK:EFFECT] Proposed Tool: bash_command\nArguments: {\"command\": \"git status\"}"],
        padding=True,
        truncation=True,
        max_length=max_len,
        return_tensors="pt",
    )
    output_names = [f"{h}_logits" for h in HEAD_ORDER]
    dyn = {
        "input_ids": {0: "batch", 1: "seq"},
        "attention_mask": {0: "batch", 1: "seq"},
    }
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
    fp32_mb = tmp_fp32.stat().st_size / (1024 * 1024)
    print(f"[EXPORT 2/3] FP32 exported ({fp32_mb:.1f} MB). Applying MatMulNBits W4 (block_size=32, sym)...", flush=True)

    quant = MatMulNBitsQuantizer(
        model=str(tmp_fp32),
        bits=4,
        block_size=32,
        is_symmetric=True,
    )
    quant.process()
    quant.model.save_model_to_file(str(out_w4), use_external_data_format=False)
    del quant
    gc.collect()

    try:
        tmp_fp32.unlink()
    except OSError:
        pass

    w4_mb = out_w4.stat().st_size / (1024 * 1024)
    print(f"[EXPORT 3/3] Saved unified W4 ONNX: {out_w4} ({w4_mb:.1f} MB)", flush=True)
    return out_w4


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-model", default="answerdotai/ModernBERT-base")
    ap.add_argument("--epochs", type=int, default=2)
    ap.add_argument("--batch-size", type=int, default=16)
    ap.add_argument("--grad-accum", type=int, default=2)
    ap.add_argument("--eval-batch-size", type=int, default=32)
    ap.add_argument("--lr", type=float, default=4e-5)
    ap.add_argument("--max-len", type=int, default=384)
    ap.add_argument("--max-train-per-task", type=int, default=0, help="0 = full dataset")
    ap.add_argument("--max-val-per-task", type=int, default=2000)
    args = ap.parse_args()

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    use_bf16 = device.type == "cuda" and torch.cuda.is_bf16_supported()
    print(f"[INIT] device={device} ({torch.cuda.get_device_name(0) if device.type == 'cuda' else 'CPU'}) | bf16={use_bf16} | seed={SEED}", flush=True)

    print("[DATA] Loading all 5 TALOS datasets...", flush=True)
    train_rows: List[Tuple[str, str, Dict[str, int]]] = []
    val_by_task: Dict[str, List[Tuple[str, str, Dict[str, int]]]] = {}
    test_by_task: Dict[str, List[Tuple[str, str, Dict[str, int]]]] = {}
    cal_by_task: Dict[str, List[Tuple[str, str, Dict[str, int]]]] = {}

    for task in ("effects", "ingress", "grounding", "path", "sens"):
        tr = load_split(task, "train", max_rows=args.max_train_per_task)
        va = load_split(task, "val", max_rows=args.max_val_per_task)
        te = load_split(task, "test", max_rows=0)
        ca = load_split(task, "calibration", max_rows=0) or va
        train_rows.extend(tr)
        val_by_task[task] = va
        test_by_task[task] = te
        cal_by_task[task] = ca
        print(f"  - {task:<10}: train={len(tr):>6} | val={len(va):>5} | cal={len(ca):>5} | test={len(te):>5}", flush=True)

    rng = random.Random(SEED)
    rng.shuffle(train_rows)
    print(f"[DATA] Total unified train rows: {len(train_rows)}", flush=True)

    tokenizer = AutoTokenizer.from_pretrained(args.base_model)
    model = UnifiedModernBERT(args.base_model).to(device)
    if device.type == "cuda" and hasattr(model.encoder, "gradient_checkpointing_enable"):
        model.encoder.gradient_checkpointing_enable()

    g = torch.Generator()
    g.manual_seed(SEED)
    train_loader = DataLoader(
        MultiTaskDataset(train_rows),
        batch_size=args.batch_size,
        shuffle=True,
        generator=g,
        collate_fn=make_collate(tokenizer, args.max_len),
        num_workers=0,
        pin_memory=(device.type == "cuda"),
    )

    total_opt_steps = math.ceil(len(train_loader) / args.grad_accum) * args.epochs
    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    scheduler = get_cosine_schedule_with_warmup(
        optimizer,
        num_warmup_steps=int(0.06 * total_opt_steps),
        num_training_steps=total_opt_steps,
    )
    scaler = torch.amp.GradScaler("cuda", enabled=(device.type == "cuda" and not use_bf16))

    best_avg_f1 = -1.0
    _OUT_DIR.mkdir(parents=True, exist_ok=True)
    best_ckpt_path = _OUT_DIR / "_tmp_best.pt"

    print(f"[TRAIN] Starting {args.epochs} epochs | steps/epoch={len(train_loader)} | opt_steps={total_opt_steps} | max_len={args.max_len}", flush=True)
    t_train0 = time.time()
    global_opt_step = 0

    for epoch in range(1, args.epochs + 1):
        model.train()
        optimizer.zero_grad(set_to_none=True)
        run_loss = 0.0
        n_batches = 0
        t_ep0 = time.time()

        for step, (input_ids, attention_mask, labels, _) in enumerate(train_loader, 1):
            input_ids = input_ids.to(device, non_blocking=True)
            attention_mask = attention_mask.to(device, non_blocking=True)
            labels = {k: v.to(device, non_blocking=True) for k, v in labels.items()}

            with torch.amp.autocast("cuda", dtype=torch.bfloat16 if use_bf16 else torch.float16, enabled=(device.type == "cuda")):
                outs = model(input_ids, attention_mask)
                loss = torch.tensor(0.0, device=device)
                active = 0
                for h_name, h_logits in zip(HEAD_ORDER, outs):
                    y = labels[h_name]
                    valid = (y != -100)
                    if valid.any():
                        loss = loss + F.cross_entropy(h_logits[valid], y[valid])
                        active += 1
                if active > 0:
                    loss = loss / active
                scaled_loss = loss / args.grad_accum

            if scaler.is_enabled():
                scaler.scale(scaled_loss).backward()
            else:
                scaled_loss.backward()

            run_loss += float(loss.item())
            n_batches += 1

            if step % args.grad_accum == 0 or step == len(train_loader):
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
                global_opt_step += 1

            if step % 200 == 0 or step == len(train_loader):
                elapsed = time.time() - t_ep0
                rate = step / max(elapsed, 1e-6)
                eta_s = (len(train_loader) - step) / max(rate, 1e-6)
                lr_now = scheduler.get_last_lr()[0]
                print(
                    f"  [Ep {epoch}/{args.epochs}] step {step:>5}/{len(train_loader)} | loss={run_loss/max(1,n_batches):.4f} | lr={lr_now:.2e} | {rate:.1f} it/s | ETA {eta_s/60:.1f}m",
                    flush=True,
                )
                run_loss = 0.0
                n_batches = 0

        print(f"[VAL Ep {epoch}] Evaluating all 5 tasks...", flush=True)
        ep_f1s = []
        for task in ("effects", "ingress", "grounding", "path", "sens"):
            m, _ = evaluate_task(model, tokenizer, task, val_by_task[task], args.max_len, args.eval_batch_size, device, use_bf16)
            for h_name, hm in m.items():
                ep_f1s.append(hm["macro_f1"])
                print(f"    {h_name:<14}: {hm}", flush=True)
        avg_f1 = float(np.mean(ep_f1s))
        print(f"[VAL Ep {epoch}] Mean Macro-F1 across 6 heads = {avg_f1:.4f}", flush=True)
        if avg_f1 > best_avg_f1:
            best_avg_f1 = avg_f1
            torch.save(model.state_dict(), best_ckpt_path)
            print(f"  -> New best checkpoint saved (mean_f1={best_avg_f1:.4f})", flush=True)

    print(f"[TRAIN DONE] Total training time: {(time.time() - t_train0)/60:.1f} min", flush=True)
    model.load_state_dict(torch.load(best_ckpt_path, map_location=device, weights_only=True))

    print("[CALIBRATE] Fitting per-head NLL temperatures...", flush=True)
    temperatures: Dict[str, float] = {}
    for task in ("effects", "ingress", "grounding", "path", "sens"):
        _, raw_out = evaluate_task(model, tokenizer, task, cal_by_task[task], args.max_len, args.eval_batch_size, device, use_bf16)
        for h_name, (logits, y_true) in raw_out.items():
            t_val = fit_temperature(logits, y_true)
            temperatures[h_name] = round(t_val, 5)
            print(f"    T[{h_name:<14}] = {t_val:.4f}", flush=True)

    print("[TEST] Evaluating on ALL 5 held-out test.jsonl splits...", flush=True)
    test_metrics: Dict[str, Dict[str, float]] = {}
    for task in ("effects", "ingress", "grounding", "path", "sens"):
        m, _ = evaluate_task(model, tokenizer, task, test_by_task[task], args.max_len, args.eval_batch_size, device, use_bf16)
        for h_name, hm in m.items():
            test_metrics[h_name] = hm
            print(f"    TEST {h_name:<14}: {hm}", flush=True)

    tokenizer.save_pretrained(str(_OUT_DIR))
    out_w4 = export_unified_w4_onnx(model, tokenizer, _OUT_DIR, args.max_len)
    try:
        best_ckpt_path.unlink()
    except OSError:
        pass

    meta = {
        "artifact": "unified_modernbert_base_w4",
        "architecture": "modernbert_unified_6head_w4",
        "base_model": args.base_model,
        "seed": SEED,
        "onnx_file": out_w4.name,
        "onnx_size_mb": round(out_w4.stat().st_size / (1024 * 1024), 2),
        "quantization": "w4_block32_sym",
        "max_len": args.max_len,
        "task_prefix": TASK_PREFIX,
        "head_order": list(HEAD_ORDER),
        "labels": LABELS,
        "temperatures": temperatures,
        "test_metrics": test_metrics,
    }
    with open(_OUT_DIR / "metadata.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    print(f"[ALL DONE] Unified backbone artifact ready at {_OUT_DIR}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
