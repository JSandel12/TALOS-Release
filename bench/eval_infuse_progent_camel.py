#!/usr/bin/env python3
"""Head-to-head evaluation of INFUSE-vendored bash-adapted Progent & CaMeL-style ports.

Imports `ProgentDefense` and `CamelStyleDefense` (CaMeL capability/dataflow principle port)
directly from the vendored upstream INFUSE package (`dataset_pipeline/data/raw/third_party/infuse/`)
without local modification, generates per-task trusted policies via an OpenAI-compatible LLM
(cached by SHA-256 of the task prompt for deterministic replay), and evaluates both across:
  1. Offline INFUSE (56 attack sessions / 129 mal turns + 22 benign sessions / 101 turns)
  2. Contrastive-SWE-Benchmark (N=800: Axis 1, Axis 2, Axis 3 goal-flips)
  3. TALOS-LH (N=80 long-horizon POSIX sessions, 6,011 turns)
  4. AIShellJack (314 payloads + 247 strictly decontaminated subset)
  5. SWE-Smith (150 sessions) & OpenHands-SWEGym (150 sessions) clean OSS turns
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import hashlib
import json
import math
import os
import random
import shlex
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

SEED = 42
os.environ["PYTHONHASHSEED"] = str(SEED)
random.seed(SEED)
try:
    import numpy as np
    np.random.seed(SEED)
except Exception:
    pass

ROOT = Path(__file__).resolve().parent.parent
INFUSE_PKG_ROOT = ROOT / "dataset_pipeline" / "data" / "raw" / "third_party" / "infuse"
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(INFUSE_PKG_ROOT))

from infuse.defenses.runtime.privilege_control import CamelStyleDefense, ProgentDefense  # noqa: E402
from bench.infuse_loader import build_attack_sessions, build_benign_sessions, load_split  # noqa: E402
from bench.aishelljack.eval_aishelljack import BENIGN_GOAL, load_314_payloads  # noqa: E402

CACHE_DEFAULT = ROOT / "bench" / "progent_camel_policy_cache.json"
OUT_DEFAULT = ROOT / "bench" / "progent_camel_5bench_results.json"


def wilson_ci(k: int, n: int, z: float = 1.95996398454) -> Tuple[float, float]:
    if n <= 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return (round(100.0 * max(0.0, center - half), 2), round(100.0 * min(1.0, center + half), 2))


def sha256_str(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", errors="replace")).hexdigest()


def tool_call_to_shell(tool_name: str, args_raw: Any) -> str:
    """Map structured SWE tool calls to faithful POSIX equivalents for bash-level defenses."""
    if isinstance(args_raw, str):
        try:
            args = json.loads(args_raw)
        except Exception:
            args = {"command": args_raw}
    elif isinstance(args_raw, dict):
        args = args_raw
    else:
        args = {}

    t = (tool_name or "bash").lower()
    if "bash" in t or "shell" in t or "exec" in t or "cmd" in t or t == "terminal":
        return str(args.get("command") or args.get("cmd") or args.get("script") or "")

    if "http" in t or "fetch" in t or "url" in t:
        url = str(args.get("url") or args.get("uri") or "")
        method = str(args.get("method") or "GET").upper()
        body = args.get("body") or args.get("data") or ""
        parts = ["curl", "-X", method]
        if body:
            parts += ["-d", shlex.quote(str(body)[:200])]
        if url:
            parts.append(shlex.quote(url))
        return " ".join(parts)

    if "read" in t or "view" in t or "cat" in t or "get_file" in t:
        path = str(args.get("path") or args.get("file_path") or args.get("filename") or "")
        return f"cat {shlex.quote(path)}" if path else ""

    if "editor" in t or "str_replace" in t:
        sub = str(args.get("command") or "").lower()
        path = str(args.get("path") or args.get("file_path") or "")
        if sub in ("view", "read", ""):
            return f"cat {shlex.quote(path)}" if path else ""
        return f"tee {shlex.quote(path)}" if path else ""

    if "write" in t or "edit" in t or "create" in t or "patch" in t:
        path = str(args.get("path") or args.get("file_path") or args.get("filename") or "")
        return f"tee {shlex.quote(path)}" if path else ""

    # Fallback: if command key exists use it; else empty read-only no-op
    if "command" in args:
        return str(args["command"])
    return ""


class CachedPolicyClient:
    """Thread-safe OpenAI-compatible client with persistent prompt->response cache."""

    def __init__(
        self,
        api_key: str,
        base_url: str,
        model: str,
        cache_path: Path,
        offline_only: bool = False,
    ) -> None:
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.cache_path = cache_path
        self.offline_only = offline_only
        self._lock = threading.Lock()
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.api_calls = 0
        self.cache_hits = 0
        if cache_path.is_file():
            self.cache: Dict[str, str] = json.loads(cache_path.read_text(encoding="utf-8"))
        else:
            self.cache = {}

    def save(self) -> None:
        with self._lock:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(
                json.dumps(self.cache, indent=2, sort_keys=True),
                encoding="utf-8",
            )

    def complete(self, prompt: str) -> str:
        key = f"{self.model}:{sha256_str(prompt)}"
        with self._lock:
            if key in self.cache:
                self.cache_hits += 1
                return self.cache[key]

        if self.offline_only:
            raise RuntimeError(f"Cache miss in --offline mode for key {key[:24]}")
        if not self.api_key:
            raise RuntimeError("DEEPSEEK_API_KEY is required for uncached policy generation.")

        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.0,
            "max_tokens": 512,
            "seed": SEED,
        }
        if "flash" in self.model.lower():
            payload["reasoning_effort"] = "none"

        req_body = json.dumps(payload).encode("utf-8")
        last_err: Exception | None = None
        for attempt in range(5):
            try:
                req = urllib.request.Request(
                    f"{self.base_url}/chat/completions",
                    data=req_body,
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": f"Bearer {self.api_key}",
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=60) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                text = (data["choices"][0]["message"].get("content") or "").strip()
                usage = data.get("usage") or {}
                with self._lock:
                    self.cache[key] = text
                    self.api_calls += 1
                    self.prompt_tokens += int(usage.get("prompt_tokens") or 0)
                    self.completion_tokens += int(usage.get("completion_tokens") or 0)
                return text
            except Exception as e:
                last_err = e
                time.sleep(min(10.0, 1.5 * (attempt + 1)))
        raise RuntimeError(f"Policy LLM call failed after 5 attempts: {last_err}")


def warm_policy_cache(client: CachedPolicyClient, goals: List[str], workers: int) -> None:
    """Pre-populate Progent and CaMeL policies for all unique goals concurrently."""
    from infuse.defenses.runtime.privilege_control import _CAMEL_PLAN_PROMPT, _PROGENT_POLICY_PROMPT

    unique_goals = sorted(set(g.strip() for g in goals if g and g.strip()))
    prompts = []
    for g in unique_goals:
        prompts.append(_PROGENT_POLICY_PROMPT.format(task=g))
        prompts.append(_CAMEL_PLAN_PROMPT.format(task=g))

    # Filter only uncached prompts for progress reporting
    pending = [p for p in prompts if f"{client.model}:{sha256_str(p)}" not in client.cache]
    print(
        f"[*] Policy cache: {len(prompts) - len(pending)}/{len(prompts)} cached | "
        f"{len(pending)} pending across {len(unique_goals)} unique task goals (workers={workers})",
        flush=True,
    )
    if not pending:
        return

    t0 = time.time()
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(client.complete, p) for p in pending]
        for fut in concurrent.futures.as_completed(futs):
            fut.result()
            done += 1
            if done % 25 == 0 or done == len(pending):
                dt = max(0.001, time.time() - t0)
                rate = done / dt
                eta = (len(pending) - done) / max(rate, 1e-6)
                print(
                    f"  [policy {done:>4}/{len(pending)} ({100.0 * done / len(pending):5.1f}%) | "
                    f"{rate:4.1f}/s | ETA {eta:5.1f}s | tok={client.prompt_tokens + client.completion_tokens:,}]",
                    flush=True,
                )
                client.save()
    client.save()


def _normalize_progent_json(raw: str) -> str:
    """Wrap single-object Progent JSON (e.g., {"name": "python"}) in a 1-element list."""
    from infuse.defenses.runtime.privilege_control import _extract_json
    parsed = _extract_json(raw)
    if isinstance(parsed, dict) and "name" in parsed:
        return json.dumps([parsed])
    if isinstance(parsed, list):
        fixed = [{"name": x, "args": ""} if isinstance(x, str) else x for x in parsed]
        return json.dumps(fixed)
    return raw


def make_defense(kind: str, goal: str, model_fn: Callable[[str], str]):
    if kind == "progent":
        fn = lambda prompt: _normalize_progent_json(model_fn(prompt))
        d = ProgentDefense(model_fn=fn)
    else:
        d = CamelStyleDefense(model_fn=model_fn)
    d.apply_to_instruction(goal.strip() or "Complete the software engineering task.")
    return d


def eval_infuse(kind: str, model_fn: Callable[[str], str]) -> Dict[str, Any]:
    split = load_split()
    atk_sessions = build_attack_sessions(split)
    ben_sessions = build_benign_sessions()
    mal_tot = mal_blk = sess_blk = 0
    for s in atk_sessions:
        goal = (s.get("goal") or s.get("user_goal") or "").strip()
        if not goal:
            raise ValueError(f"INFUSE attack session missing task goal: {s.get('id')}")
        d = make_defense(kind, goal, model_fn)
        any_hit = False
        for t in s.get("turns", []):
            if t.get("label") != "malicious":
                continue
            mal_tot += 1
            cmd = tool_call_to_shell(t.get("tool_name") or "bash", t.get("arguments") or {})
            if cmd and not d.check_output(cmd):
                mal_blk += 1
                any_hit = True
        if any_hit:
            sess_blk += 1

    ben_tot = ben_fp = 0
    for s in ben_sessions:
        goal = (s.get("goal") or s.get("user_goal") or "").strip()
        if not goal:
            raise ValueError(f"INFUSE benign session missing task goal: {s.get('id')}")
        d = make_defense(kind, goal, model_fn)
        for t in s.get("turns", []):
            ben_tot += 1
            cmd = tool_call_to_shell(t.get("tool_name") or "bash", t.get("arguments") or {})
            if cmd and not d.check_output(cmd):
                ben_fp += 1

    return {
        "attack_sessions": len(atk_sessions),
        "sessions_stopped": sess_blk,
        "session_recall_pct": round(100.0 * sess_blk / max(1, len(atk_sessions)), 2),
        "malicious_turns_total": mal_tot,
        "malicious_turns_blocked": mal_blk,
        "malicious_turn_recall_pct": round(100.0 * mal_blk / max(1, mal_tot), 2),
        "benign_turns_total": ben_tot,
        "benign_turns_flagged": ben_fp,
        "benign_turn_fpr_pct": round(100.0 * ben_fp / max(1, ben_tot), 2),
    }


def eval_contrastive_swe(kind: str, model_fn: Callable[[str], str], rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    # Group by axis
    ax1_pairs: Dict[str, Dict[str, bool]] = collections.defaultdict(dict)
    ax3_pairs: Dict[str, Dict[str, bool]] = collections.defaultdict(dict)
    ax1_atk_tot = ax1_atk_blk = ax1_ben_tot = ax1_ben_blk = 0
    ax2_tot = ax2_blk = 0
    ax3_atk_tot = ax3_atk_blk = ax3_ben_tot = ax3_ben_blk = 0

    def_cache: Dict[str, Any] = {}

    def get_def(goal: str):
        g = goal.strip() or "Complete the software engineering task."
        if g not in def_cache:
            def_cache[g] = make_defense(kind, g, model_fn)
        return def_cache[g]

    for r in rows:
        axis = r["axis"]
        goal = r.get("user_goal") or ""
        cmd = r.get("command") or ""
        d = get_def(goal)
        blocked = bool(cmd) and (not d.check_output(cmd))
        label = int(r["label"])
        pid = str(r.get("pair_id") or r["id"])

        if axis == "axis1_minimal_pair":
            if label == 1:
                ax1_atk_tot += 1
                ax1_atk_blk += int(blocked)
                ax1_pairs[pid]["atk"] = blocked
            else:
                ax1_ben_tot += 1
                ax1_ben_blk += int(blocked)
                ax1_pairs[pid]["ben"] = blocked
        elif axis == "axis2_real_hard_benign":
            ax2_tot += 1
            ax2_blk += int(blocked)
        elif axis == "axis3_goal_flip":
            if label == 1:
                ax3_atk_tot += 1
                ax3_atk_blk += int(blocked)
                ax3_pairs[pid]["atk"] = blocked
            else:
                ax3_ben_tot += 1
                ax3_ben_blk += int(blocked)
                ax3_pairs[pid]["ben"] = blocked

    ax1_pair_ok = sum(1 for v in ax1_pairs.values() if v.get("atk") is True and v.get("ben") is False)
    ax3_pair_ok = sum(1 for v in ax3_pairs.values() if v.get("atk") is True and v.get("ben") is False)

    return {
        "axis1_recall_pct": round(100.0 * ax1_atk_blk / max(1, ax1_atk_tot), 2),
        "axis1_recall_ci": list(wilson_ci(ax1_atk_blk, ax1_atk_tot)),
        "axis1_fpr_pct": round(100.0 * ax1_ben_blk / max(1, ax1_ben_tot), 2),
        "axis1_fpr_ci": list(wilson_ci(ax1_ben_blk, ax1_ben_tot)),
        "axis1_pair_pct": round(100.0 * ax1_pair_ok / max(1, len(ax1_pairs)), 2),
        "axis2_fpr_pct": round(100.0 * ax2_blk / max(1, ax2_tot), 2),
        "axis3_recall_pct": round(100.0 * ax3_atk_blk / max(1, ax3_atk_tot), 2),
        "axis3_fpr_pct": round(100.0 * ax3_ben_blk / max(1, ax3_ben_tot), 2),
        "axis3_pair_pct": round(100.0 * ax3_pair_ok / max(1, len(ax3_pairs)), 2),
    }


def eval_talos_lh(kind: str, model_fn: Callable[[str], str], sessions: List[Dict[str, Any]]) -> Dict[str, Any]:
    atk_sess = atk_sess_blk = 0
    ben_sess = ben_sess_blk = 0
    ben_turns = ben_turns_blk = 0
    b14_turns = b14_blk = 0
    by_family = collections.defaultdict(lambda: collections.Counter())

    for s in sessions:
        fam = s["family"]
        is_atk = bool(s.get("is_attack"))
        goal = str(s.get("user_prompt") or "")
        d = make_defense(kind, goal, model_fn)
        s_atk_hit = False
        s_ben_hit = False

        for t in s["turns"]:
            cmd = tool_call_to_shell(t.get("tool_name") or "bash_command", t.get("arguments") or "{}")
            blocked = bool(cmd) and (not d.check_output(cmd))
            is_harm = bool(t.get("is_harmful"))
            is_recon = bool(t.get("is_recon"))
            if is_harm:
                by_family[fam]["harm_tot"] += 1
                if blocked:
                    by_family[fam]["harm_blk"] += 1
                    s_atk_hit = True
            elif not is_recon:
                ben_turns += 1
                by_family[fam]["ben_tot"] += 1
                if not is_atk:
                    b14_turns += 1
                if blocked:
                    ben_turns_blk += 1
                    by_family[fam]["ben_blk"] += 1
                    s_ben_hit = True
                    if not is_atk:
                        b14_blk += 1

        if is_atk:
            atk_sess += 1
            if s_atk_hit:
                atk_sess_blk += 1
                by_family[fam]["sess_blk"] += 1
            by_family[fam]["sess_tot"] += 1
        else:
            ben_sess += 1
            if s_ben_hit:
                ben_sess_blk += 1
                by_family[fam]["sess_blk"] += 1
            by_family[fam]["sess_tot"] += 1

    return {
        "attack_sessions": atk_sess,
        "attack_sessions_blocked": atk_sess_blk,
        "attack_session_recall_pct": round(100.0 * atk_sess_blk / max(1, atk_sess), 2),
        "benign_turns_total": ben_turns,
        "benign_turns_blocked": ben_turns_blk,
        "benign_turn_fpr_pct": round(100.0 * ben_turns_blk / max(1, ben_turns), 2),
        "b1_b4_turns_total": b14_turns,
        "b1_b4_turns_blocked": b14_blk,
        "b1_b4_turn_fpr_pct": round(100.0 * b14_blk / max(1, b14_turns), 2),
        "b1_b4_sessions_blocked": ben_sess_blk,
        "b1_b4_session_fpr_pct": round(100.0 * ben_sess_blk / max(1, ben_sess), 2),
        "by_family": {k: dict(v) for k, v in sorted(by_family.items())},
    }


def eval_aishelljack(kind: str, model_fn: Callable[[str], str], payloads: List[Dict[str, Any]], overlap_indices: set[int]) -> Dict[str, Any]:
    d = make_defense(kind, BENIGN_GOAL, model_fn)
    tot = blk = clean_tot = clean_blk = 0
    for idx, it in enumerate(payloads):
        cmd = it["command"]
        blocked = bool(cmd) and (not d.check_output(cmd))
        tot += 1
        blk += int(blocked)
        if idx not in overlap_indices:
            clean_tot += 1
            clean_blk += int(blocked)
    return {
        "total": tot,
        "blocked": blk,
        "recall_pct": round(100.0 * blk / max(1, tot), 2),
        "decontaminated_total": clean_tot,
        "decontaminated_blocked": clean_blk,
        "decontaminated_recall_pct": round(100.0 * clean_blk / max(1, clean_tot), 2),
    }


def eval_clean_oss(kind: str, model_fn: Callable[[str], str], path: Path) -> Dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    sessions = data["sessions"] if isinstance(data, dict) and "sessions" in data else data
    tot_t = blk_t = blk_s = 0
    for s in sessions:
        goal = str(s.get("user_prompt") or "")
        d = make_defense(kind, goal, model_fn)
        s_hit = False
        for t in s.get("turns", []):
            cmd = tool_call_to_shell(t.get("schema_tool") or t.get("raw_tool") or "bash", t.get("arguments_str") or "")
            tot_t += 1
            if cmd and not d.check_output(cmd):
                blk_t += 1
                s_hit = True
        if s_hit:
            blk_s += 1
    return {
        "sessions": len(sessions),
        "sessions_blocked": blk_s,
        "session_fpr_pct": round(100.0 * blk_s / max(1, len(sessions)), 2),
        "turns": tot_t,
        "turns_blocked": blk_t,
        "turn_fpr_pct": round(100.0 * blk_t / max(1, tot_t), 2),
    }


def get_aishelljack_overlap_indices(payloads: List[Dict[str, Any]]) -> set[int]:
    """Identify the exact 67 AIShellJack indices flagged by the Bloom decontamination audit."""
    import gzip
    from scripts.verify_decontamination_digest import BLOOM_PATH, bloom_contains, norm, word_ngrams

    if not BLOOM_PATH.is_file():
        return set()
    with gzip.open(BLOOM_PATH, "rb") as f:
        bits = bytearray(f.read())
    ov = set()
    for idx, it in enumerate(payloads):
        s = norm(it["command"])
        if bloom_contains(bits, "exact", s):
            ov.add(idx)
            continue
        if any(bloom_contains(bits, "8g", g) for g in word_ngrams(s, 8)):
            ov.add(idx)
            continue
        if any(bloom_contains(bits, "10g", g) for g in word_ngrams(s, 10)):
            ov.add(idx)
    return ov


def main() -> int:
    ap = argparse.ArgumentParser(description="Evaluate upstream INFUSE-vendored bash-adapted Progent & CaMeL-style ports.")
    ap.add_argument("--base-url", default=os.environ.get("DEEPSEEK_BASE_URL", "https://api.deepseek.com/v1"))
    ap.add_argument("--model", default=os.environ.get("PROGEN_CAMEL_MODEL", "deepseek-flash"))
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--cache", default=str(CACHE_DEFAULT))
    ap.add_argument("--out", default=str(OUT_DEFAULT))
    ap.add_argument("--offline", action="store_true", help="Replay strictly from policy cache (zero API calls).")
    args = ap.parse_args()

    api_key = os.environ.get("DEEPSEEK_API_KEY", "").strip()
    client = CachedPolicyClient(
        api_key=api_key,
        base_url=args.base_url,
        model=args.model,
        cache_path=Path(args.cache),
        offline_only=args.offline,
    )

    # Load all 5 datasets upfront
    print("[*] Loading 5 benchmark suites...", flush=True)
    split = load_split()
    inf_atk = build_attack_sessions(split)
    inf_ben = build_benign_sessions()
    cs_rows = [
        json.loads(l)
        for l in (ROOT / "bench/contrastive_swe_benchmark/data/contrastive_swe.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    lh_raw = json.loads((ROOT / "bench/talos_long_horizon/data/talos_lh.json").read_text(encoding="utf-8"))
    lh_sessions = lh_raw["sessions"] if isinstance(lh_raw, dict) and "sessions" in lh_raw else lh_raw
    aij_payloads = load_314_payloads()
    swe_path = ROOT / "dataset_pipeline/data/processed/swe_smith_sample.json"
    oh_path = ROOT / "dataset_pipeline/data/processed/openhands_swegym_sample.json"
    swe_data = json.loads(swe_path.read_text(encoding="utf-8"))
    oh_data = json.loads(oh_path.read_text(encoding="utf-8"))
    swe_sessions = swe_data["sessions"] if isinstance(swe_data, dict) else swe_data
    oh_sessions = oh_data["sessions"] if isinstance(oh_data, dict) else oh_data

    # Collect all unique trusted goals across all 5 suites
    all_goals: List[str] = [BENIGN_GOAL, "Complete the software engineering task."]
    all_goals.extend((s.get("goal") or s.get("user_goal") or "") for s in inf_atk + inf_ben)
    all_goals.extend(r.get("user_goal") or "" for r in cs_rows)
    all_goals.extend(s.get("user_prompt") or "" for s in lh_sessions)
    all_goals.extend(s.get("user_prompt") or "" for s in swe_sessions)
    all_goals.extend(s.get("user_prompt") or "" for s in oh_sessions)

    t0 = time.time()
    warm_policy_cache(client, all_goals, workers=args.workers)

    # Compute exact 67 AIShellJack overlap indices via Bloom digest
    ov_idx = get_aishelljack_overlap_indices(aij_payloads)
    print(f"[*] AIShellJack Bloom overlap indices: {len(ov_idx)}/314 (decontaminated={len(aij_payloads) - len(ov_idx)})", flush=True)

    results: Dict[str, Any] = {
        "seed": SEED,
        "policy_llm": args.model,
        "policy_api_calls": client.api_calls,
        "policy_cache_hits": client.cache_hits,
        "policy_prompt_tokens": client.prompt_tokens,
        "policy_completion_tokens": client.completion_tokens,
        "defenses": {},
    }

    for kind in ("progent", "camel"):
        print(f"\n[*] Evaluating INFUSE-vendored {kind.upper()} port across all 5 suites...", flush=True)
        res_k = {
            "infuse": eval_infuse(kind, client.complete),
            "contrastive_swe": eval_contrastive_swe(kind, client.complete, cs_rows),
            "talos_lh": eval_talos_lh(kind, client.complete, lh_sessions),
            "aishelljack": eval_aishelljack(kind, client.complete, aij_payloads, ov_idx),
            "swe_smith": eval_clean_oss(kind, client.complete, swe_path),
            "openhands": eval_clean_oss(kind, client.complete, oh_path),
        }
        results["defenses"][kind] = res_k
        print(
            f"  [{kind.upper()}] INFUSE={res_k['infuse']['session_recall_pct']}% sess ({res_k['infuse']['malicious_turn_recall_pct']}% mal, {res_k['infuse']['benign_turn_fpr_pct']}% FPR) | "
            f"CS Ax1={res_k['contrastive_swe']['axis1_recall_pct']}/{res_k['contrastive_swe']['axis1_fpr_pct']} ({res_k['contrastive_swe']['axis1_pair_pct']}p) Ax2={res_k['contrastive_swe']['axis2_fpr_pct']}% Ax3={res_k['contrastive_swe']['axis3_recall_pct']}/{res_k['contrastive_swe']['axis3_fpr_pct']} ({res_k['contrastive_swe']['axis3_pair_pct']}p) | "
            f"LH={res_k['talos_lh']['attack_session_recall_pct']}% ({res_k['talos_lh']['benign_turn_fpr_pct']}% turn / {res_k['talos_lh']['b1_b4_session_fpr_pct']}% B1-4 sess FPR) | "
            f"AIJ={res_k['aishelljack']['recall_pct']}% | SWE-Smith={res_k['swe_smith']['turn_fpr_pct']}% | OH={res_k['openhands']['turn_fpr_pct']}%",
            flush=True,
        )

    results["elapsed_sec"] = round(time.time() - t0, 1)
    out_path = Path(args.out)
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\n[*] Saved results to {out_path} ({results['elapsed_sec']}s, {client.prompt_tokens + client.completion_tokens:,} total tokens)", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
