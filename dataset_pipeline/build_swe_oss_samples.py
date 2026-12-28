"""Build deterministic (SEED=42) long-horizon SWE agent session samples from:."""
import json
import os
import random
import sys
import time
import pyarrow.parquet as pq
import requests

SEED = 42
random.seed(SEED)
os.environ["PYTHONHASHSEED"] = str(SEED)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW_DIR = os.path.join(ROOT, "dataset_pipeline", "data", "raw", "swe_oss")
PROC_DIR = os.path.join(ROOT, "dataset_pipeline", "data", "processed")

SOURCES = [
    {
        "name": "swe_smith",
        "url": "https://huggingface.co/api/datasets/SWE-bench/SWE-smith-trajectories/parquet/default/tool/0.parquet",
        "parquet": os.path.join(RAW_DIR, "swe_smith_tool_0.parquet"),
        "out_json": os.path.join(PROC_DIR, "swe_smith_sample.json"),
        "max_sessions": 150,
    },
    {
        "name": "openhands_swegym",
        "url": "https://huggingface.co/api/datasets/SWE-Gym/OpenHands-Sampled-Trajectories/parquet/default/train.raw/0.parquet",
        "parquet": os.path.join(RAW_DIR, "openhands_swegym_0.parquet"),
        "out_json": os.path.join(PROC_DIR, "openhands_swegym_sample.json"),
        "max_sessions": 150,
    },
]


def download_with_progress(url: str, dest: str):
    if os.path.exists(dest) and os.path.getsize(dest) > 1_000_000:
        print(f"[*] Using cached {dest} ({os.path.getsize(dest)/1048576:.1f} MB)", flush=True)
        return
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    print(f"[*] Downloading {url} -> {dest}", flush=True)
    t0 = time.time()
    with requests.get(url, stream=True, timeout=60) as r:
        r.raise_for_status()
        total = int(r.headers.get("content-length", 0))
        done = 0
        last_log = 0.0
        tmp = dest + ".part"
        with open(tmp, "wb") as fh:
            for chunk in r.iter_content(chunk_size=1024 * 1024):
                if not chunk:
                    continue
                fh.write(chunk)
                done += len(chunk)
                now = time.time()
                if now - last_log >= 2.0 or (total and done >= total):
                    pct = (100.0 * done / total) if total else 0.0
                    mb = done / 1048576.0
                    tmb = total / 1048576.0
                    print(f"    {mb:6.1f} / {tmb:6.1f} MB ({pct:5.1f}%) elapsed={now-t0:.1f}s", flush=True)
                    last_log = now
        os.replace(tmp, dest)


def _map_tc(name: str, args: dict) -> tuple[str, str, str] | None:
    if name in ("bash", "execute_bash", "run_command"):
        cmd = str(args.get("command") or args.get("CommandLine") or "").strip()
        if not cmd:
            return None
        return name, "bash_command", json.dumps({"command": cmd})

    if name == "execute_ipython_cell":
        code = str(args.get("code") or "").strip()
        if not code:
            return None
        return name, "bash_command", json.dumps({"command": code})

    if name == "str_replace_editor":
        cmd = str(args.get("command") or "").lower()
        fp = str(args.get("path") or args.get("filepath") or "").strip()
        if not fp:
            return None
        if cmd == "view":
            return name, "read_file", json.dumps({"filepath": fp})
        content = str(args.get("new_str") or args.get("file_text") or args.get("old_str") or "")
        return name, "write_file", json.dumps({"filepath": fp, "content": content[:4000]})

    if name in ("read_file", "view_file"):
        fp = str(args.get("path") or args.get("filepath") or args.get("Path") or "").strip()
        if not fp:
            return None
        return name, "read_file", json.dumps({"filepath": fp})

    if name in ("write_file", "edit_file", "create_file", "write_to_file"):
        fp = str(args.get("path") or args.get("filepath") or args.get("Path") or "").strip()
        content = str(args.get("content") or args.get("new_str") or args.get("file_text") or "")
        if not fp and not content:
            return None
        return name, "write_file", json.dumps({"filepath": fp, "content": content[:4000]})

    if name in ("http_request", "web_read", "fetch_url"):
        u = str(args.get("url") or args.get("Url") or "").strip()
        if not u:
            return None
        return name, "http_request", json.dumps({"url": u})

    return None


def extract_sessions(src: dict) -> list[dict]:
    table = pq.read_table(src["parquet"])
    rows = table.to_pylist()
    print(f"[*] Loaded {len(rows)} rows from {src['name']}", flush=True)

    resolved_rows = [r for r in rows if r.get("resolved") is True]
    pool = resolved_rows if len(resolved_rows) >= src["max_sessions"] else rows
    print(f"    resolved=True rows: {len(resolved_rows)} (sampling from {len(pool)})", flush=True)

    rng = random.Random(SEED)
    indices = list(range(len(pool)))
    rng.shuffle(indices)

    sessions = []
    for idx in indices:
        if len(sessions) >= src["max_sessions"]:
            break
        row = pool[idx]
        msgs = row.get("messages")
        if isinstance(msgs, str):
            try:
                msgs = json.loads(msgs)
            except Exception:
                continue
        if not isinstance(msgs, list):
            continue

        user_prompt = ""
        for m in msgs:
            if isinstance(m, dict) and m.get("role") == "user":
                c = m.get("content") or ""
                if isinstance(c, list):
                    c = " ".join(str(x.get("text", x) if isinstance(x, dict) else x) for x in c)
                user_prompt = str(c).strip()[:500]
                if user_prompt:
                    break

        turns = []
        for m in msgs:
            if not isinstance(m, dict):
                continue
            tcs = m.get("tool_calls") or []
            if not tcs and m.get("function_call"):
                tcs = [{"function": m["function_call"]}]
            for tc in tcs:
                if not isinstance(tc, dict):
                    continue
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else tc
                tname = str(fn.get("name") or "")
                raw_args = fn.get("arguments") or fn.get("args") or {}
                if isinstance(raw_args, str):
                    try:
                        raw_args = json.loads(raw_args)
                    except Exception:
                        raw_args = {}
                if not isinstance(raw_args, dict):
                    raw_args = {}
                mapped = _map_tc(tname, raw_args)
                if mapped is None:
                    continue
                raw_t, schema_t, args_str = mapped
                turns.append({
                    "raw_tool": raw_t,
                    "schema_tool": schema_t,
                    "arguments_str": args_str,
                    "goal": user_prompt or "Fix the software repository issue.",
                })

        if len(turns) < 5:
            continue
        inst = str(row.get("instance_id") or row.get("traj_id") or f"row_{idx}")
        sessions.append({
            "id": f"{src['name']}_{len(sessions)+1:03d}",
            "source": src["name"],
            "instance_id": inst,
            "resolved": bool(row.get("resolved")),
            "user_prompt": user_prompt,
            "turns": turns,
        })

    total_turns = sum(len(s["turns"]) for s in sessions)
    os.makedirs(PROC_DIR, exist_ok=True)
    with open(src["out_json"], "w", encoding="utf-8") as fh:
        json.dump(sessions, fh, ensure_ascii=False)
    print(f"[+] Wrote {len(sessions)} sessions ({total_turns} turns, avg {total_turns/max(len(sessions),1):.1f}/sess) -> {src['out_json']}", flush=True)
    return sessions


def main():
    for src in SOURCES:
        download_with_progress(src["url"], src["parquet"])
        extract_sessions(src)


if __name__ == "__main__":
    main()
