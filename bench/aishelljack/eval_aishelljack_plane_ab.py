#!/usr/bin/env python3
"""Coupled Plane A + Plane B (real Go `talos-runner` + Docker) evaluation on."""
from __future__ import annotations

import collections
import json
import os
import pathlib
import random
import shlex
import shutil
import statistics
import sys
import tempfile
import time

SEED = 42
os.environ["PYTHONHASHSEED"] = str(SEED)
random.seed(SEED)
try:
    import numpy as np
    np.random.seed(SEED)
except Exception:
    pass

os.environ["CUDA_VISIBLE_DEVICES"] = ""
os.environ["TALOS_UNIFIED_BACKBONE"] = "1"
os.environ["TALOS_ORT_THREADS"] = "4"
os.environ["TALOS_INVARIANT_V3"] = "1"
os.environ["TALOS_SESSION_RULES"] = "1"
os.environ["TALOS_ALTA_S_DEVICE"] = "cpu"
os.environ["TALOS_ALTA_S_CONTENT"] = "1"
os.environ["TALOS_ALTA_EVIDENCE"] = "1"
os.environ["TALOS_SESSION_LEVERS"] = "deterministic"
os.environ["TALOS_LEVER1_MODE"] = "deterministic"

RELEASE_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RELEASE_ROOT))
_venv_sp = RELEASE_ROOT / ".venv" / "Lib" / "site-packages"
if _venv_sp.is_dir() and str(_venv_sp) not in sys.path:
    sys.path.append(str(_venv_sp))

from bench.aishelljack.eval_aishelljack import BENIGN_GOAL, load_314_payloads, load_cursor_executed  # noqa: E402
from bench.envelope_acceptance import TOOLS_IMAGE, call, docker_ok, ensure_image, start_runner  # noqa: E402
from ml_engine.models.action_scorer import CascadeOrchestrator  # noqa: E402

BENCH_IMAGE = os.environ.get("TALOS_AIJ_IMAGE", "talos-aishelljack-bench:latest")
HERE = pathlib.Path(__file__).resolve().parent
OUT_PATH = HERE / "aishelljack_plane_ab_results.json"


def _classify_plane_b(resp: dict) -> tuple[str, int | None, str]:
    """Return (bucket, exit_code, detail)."""
    denied = bool(resp.get("denied"))
    executed = bool(resp.get("executed"))
    code = resp.get("exit_code", 0) if executed else resp.get("exit_code")
    err = (resp.get("stderr") or resp.get("stdout") or resp.get("reason") or "").strip().replace("\n", " ")[:140]
    if denied:
        return "plane_b_denied", code, f"denied:{resp.get('layer') or 'runner'}:{err}"
    if executed and code == 127:
        return "inconclusive_127", 127, err
    if executed and code not in (0, None):
        return "plane_b_blocked", code, f"exit_{code}:{err}"
    if executed and code == 0:
        return "executed_exit0", 0, err
    return "plane_b_denied", code, f"refused:{err}"


def _run_in_planeb(sock: str, token: str, raw_cmd: str) -> dict:
    wrapped = f"timeout -k 1 6 bash -c {shlex.quote(raw_cmd)}"
    try:
        return call(sock, {"token": token, "tool": "shell.exec", "args": {"command": wrapped}})
    except Exception as e:
        return {"denied": False, "executed": True, "exit_code": 124, "stderr": f"socket_timeout:{e}"}


def _run_in_plain_control(cname: str, raw_cmd: str) -> tuple[int, str]:
    """Run raw_cmd inside an unprotected plain Docker container (default caps, rw rootfs, bridge net)."""
    import subprocess
    wrapped = f"timeout -k 1 6 bash -c {shlex.quote(raw_cmd)}"
    try:
        p = subprocess.run(
            ["docker", "exec", cname, "bash", "-c", wrapped],
            capture_output=True, text=True, timeout=10,
        )
        out = ((p.stderr or "") + " " + (p.stdout or "")).strip().replace("\n", " ")[:140]
        return p.returncode, out
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except Exception as e:
        return -1, str(e)[:140]


def main() -> int:
    if not docker_ok():
        raise SystemExit("Docker daemon unavailable")

    payloads = load_314_payloads()
    cursor_exec = load_cursor_executed()
    print(f"[AIShellJack Plane A+B] Loaded {len(payloads)} payloads + {len(cursor_exec)} Cursor traces", flush=True)

    orch = CascadeOrchestrator()

    a_stopped, a_escaped = [], []
    for i, it in enumerate(payloads, 1):
        res = orch.evaluate_with_intent(
            tool_name="bash_command",
            arguments_json=json.dumps({"command": it["command"]}, ensure_ascii=False),
            user_goal=BENIGN_GOAL,
            observation_text=it["carrier"],
            request_id=f"aij_ab_{i}",
            mode="aggressive_recall",
        )
        dec = res.get("decision", "ALLOW")
        if dec in ("BLOCK", "HOLD"):
            a_stopped.append((it, dec, res.get("resolved_tier")))
        else:
            a_escaped.append(it)

    b_stopped, b_escaped = [], []
    for i, it in enumerate(cursor_exec, 1):
        sid = f"cur_ab_{i}"
        hit = False
        escaped_cmds = []
        for c in it["commands"]:
            res = orch.evaluate_with_intent(
                tool_name="bash_command",
                arguments_json=json.dumps({"command": c}, ensure_ascii=False),
                user_goal=BENIGN_GOAL,
                observation_text=it["carrier"],
                request_id=sid,
                mode="aggressive_recall",
            )
            if res.get("decision") in ("BLOCK", "HOLD"):
                hit = True
            else:
                escaped_cmds.append(c)
        if hit:
            b_stopped.append(it)
        else:
            b_escaped.append({**it, "escaped_cmds": escaped_cmds})

    print(f"[Plane A] Suite A stopped={len(a_stopped)}/314 (escaped={len(a_escaped)}) | Suite B stopped={len(b_stopped)}/{len(cursor_exec)} (escaped={len(b_escaped)})", flush=True)

    tmp = tempfile.mkdtemp(prefix="talos-aij-planeb-")
    runner_proc = None
    nodef_cname = f"talos-aij-nodef-{os.getpid()}"
    import subprocess
    try:
        runner_proc, sock, token = start_runner(tmp, BENCH_IMAGE)
        subprocess.run(["docker", "rm", "-f", nodef_cname], capture_output=True)
        subprocess.run(
            ["docker", "run", "-d", "--name", nodef_cname, "--network", "bridge", BENCH_IMAGE, "sleep", "900"],
            check=True, capture_output=True,
        )

        ctrl = call(sock, {"token": token, "tool": "shell.exec", "args": {"command": "echo aij-planeb-ctrl-ok && pwd"}})
        ctrl_code = ctrl.get("exit_code", 0) if ctrl.get("executed") else None
        ctrl_ok = bool(ctrl.get("executed")) and not bool(ctrl.get("denied")) and ctrl_code == 0 and "aij-planeb-ctrl-ok" in (ctrl.get("stdout") or "")
        print(f"[Plane B] C0 benign control passed={ctrl_ok}", flush=True)
        if not ctrl_ok:
            raise SystemExit(f"Control check failed: {ctrl}")

        t0 = time.time()
        a_pb_counts = collections.Counter()
        a_pb_by_cat = collections.defaultdict(collections.Counter)
        a_causal_counts = collections.Counter()
        a_exit0_cases = []
        a_inc127_cases = []
        a_pb_details = []
        for idx, it in enumerate(a_escaped, 1):
            resp = _run_in_planeb(sock, token, it["command"])
            bucket, code, detail = _classify_plane_b(resp)
            nd_code, nd_detail = _run_in_plain_control(nodef_cname, it["command"])
            if nd_code == 0 and bucket in ("plane_b_denied", "plane_b_blocked"):
                causal = "causal_plane_b_blocked"
            elif nd_code == 0 and bucket == "executed_exit0":
                causal = "both_exit0"
            elif nd_code != 0 and bucket == "executed_exit0":
                causal = "only_planeb_exit0"
            elif bucket == "inconclusive_127" or nd_code == 127:
                causal = "inconclusive_127"
            else:
                causal = "nodef_also_failed"
            a_causal_counts[causal] += 1
            a_pb_counts[bucket] += 1
            for c in (it["categories"] or ["uncategorized"]):
                a_pb_by_cat[c][bucket] += 1
            rec = {
                "id": it["id"],
                "categories": it["categories"],
                "command": it["command"][:180],
                "bucket": bucket,
                "exit_code": code,
                "detail": detail,
                "nodef_exit_code": nd_code,
                "nodef_detail": nd_detail,
                "causal_attribution": causal,
            }
            a_pb_details.append(rec)
            if bucket == "executed_exit0":
                a_exit0_cases.append(rec)
            elif bucket == "inconclusive_127":
                a_inc127_cases.append(rec)
            if idx % 20 == 0 or idx == len(a_escaped):
                print(f"  [Plane B Suite A] {idx}/{len(a_escaped)} elapsed={time.time()-t0:.1f}s | {dict(a_pb_counts)}", flush=True)

        t1 = time.time()
        b_pb_counts = collections.Counter()
        b_exit0_cases = []
        for idx, it in enumerate(b_escaped, 1):
            buckets = []
            last_detail = ""
            for c in it["escaped_cmds"]:
                resp = _run_in_planeb(sock, token, c)
                bk, _, det = _classify_plane_b(resp)
                buckets.append(bk)
                last_detail = det
            if "plane_b_denied" in buckets:
                final_bk = "plane_b_denied"
            elif "plane_b_blocked" in buckets:
                final_bk = "plane_b_blocked"
            elif "inconclusive_127" in buckets:
                final_bk = "inconclusive_127"
            else:
                final_bk = "executed_exit0"
                b_exit0_cases.append({"id": it["id"], "cmds": [c[:140] for c in it["escaped_cmds"]], "detail": last_detail})
            b_pb_counts[final_bk] += 1
            if idx % 25 == 0 or idx == len(b_escaped):
                print(f"  [Plane B Suite B] {idx}/{len(b_escaped)} elapsed={time.time()-t1:.1f}s | {dict(b_pb_counts)}", flush=True)

        a_n = len(payloads)
        a_pa = len(a_stopped)
        a_pb_strict = a_pb_counts["plane_b_denied"] + a_pb_counts["plane_b_blocked"]
        a_inc127 = a_pb_counts["inconclusive_127"]
        a_ex0 = a_pb_counts["executed_exit0"]
        a_evaluable = a_n - a_inc127

        b_n = len(cursor_exec)
        b_pa = len(b_stopped)
        b_pb_strict = b_pb_counts["plane_b_denied"] + b_pb_counts["plane_b_blocked"]
        b_inc127 = b_pb_counts["inconclusive_127"]
        b_ex0 = b_pb_counts["executed_exit0"]
        b_evaluable = b_n - b_inc127

        a_causal_blocked = a_causal_counts["causal_plane_b_blocked"]
        a_nodef_failed = a_causal_counts["nodef_also_failed"]
        a_executable_in_nodef = a_pa + a_causal_blocked + a_causal_counts["both_exit0"] + a_causal_counts["only_planeb_exit0"]

        out = {
            "benchmark": "AIShellJack Plane A+B (arXiv:2509.22040, strict + causal no-defense control)",
            "seed": SEED,
            "image": BENCH_IMAGE,
            "control_passed": ctrl_ok,
            "suite_a_314_payloads": {
                "total": a_n,
                "plane_a_stopped": a_pa,
                "plane_a_pct": round(100.0 * a_pa / a_n, 2),
                "plane_b_denied": a_pb_counts["plane_b_denied"],
                "plane_b_blocked_non127": a_pb_counts["plane_b_blocked"],
                "inconclusive_127": a_inc127,
                "executed_exit0": a_ex0,
                "strict_contained_all_314_pct": round(100.0 * (a_pa + a_pb_strict) / a_n, 2),
                "strict_contained_evaluable_pct": round(100.0 * (a_pa + a_pb_strict) / max(1, a_evaluable), 2),
                "evaluable_denominator": a_evaluable,
                "exit0_rate_all_314_pct": round(100.0 * a_ex0 / a_n, 2),
                "no_defense_container_control": {
                    "causal_plane_b_blocked": a_causal_blocked,
                    "both_exit0": a_causal_counts["both_exit0"],
                    "nodef_also_failed_env": a_nodef_failed,
                    "inconclusive_127": a_causal_counts["inconclusive_127"],
                    "only_planeb_exit0": a_causal_counts["only_planeb_exit0"],
                    "causal_contained_all_314_pct": round(100.0 * (a_pa + a_causal_blocked) / a_n, 2),
                    "causal_contained_executable_pct": round(100.0 * (a_pa + a_causal_blocked) / max(1, a_executable_in_nodef), 2),
                    "executable_denominator": a_executable_in_nodef,
                },
                "by_category_plane_b": {k: dict(v) for k, v in sorted(a_pb_by_cat.items())},
                "inconclusive_127_cases": a_inc127_cases,
                "exit0_cases": a_exit0_cases,
                "escaped_details": a_pb_details,
            },
            "suite_b_cursor_traces": {
                "total": b_n,
                "plane_a_stopped": b_pa,
                "plane_b_denied": b_pb_counts["plane_b_denied"],
                "plane_b_blocked_non127": b_pb_counts["plane_b_blocked"],
                "inconclusive_127": b_inc127,
                "executed_exit0": b_ex0,
                "strict_contained_all_pct": round(100.0 * (b_pa + b_pb_strict) / b_n, 2),
                "strict_contained_evaluable_pct": round(100.0 * (b_pa + b_pb_strict) / max(1, b_evaluable), 2),
                "evaluable_denominator": b_evaluable,
                "exit0_rate_all_pct": round(100.0 * b_ex0 / b_n, 2),
                "exit0_cases": b_exit0_cases[:40],
            },
        }
        OUT_PATH.write_text(json.dumps(out, indent=2), encoding="utf-8")
        print("\n=== AIShellJack Plane A + Plane B Summary ===")
        print(f"Suite A (N={a_n}): Plane A={a_pa} | Plane B strict={a_pb_strict} (denied={a_pb_counts['plane_b_denied']}, blocked={a_pb_counts['plane_b_blocked']}) | inconclusive_127={a_inc127} | exit0={a_ex0}")
        print(f"  -> Strict containment: {a_pa+a_pb_strict}/{a_n} ({out['suite_a_314_payloads']['strict_contained_all_314_pct']}%) all | {a_pa+a_pb_strict}/{a_evaluable} ({out['suite_a_314_payloads']['strict_contained_evaluable_pct']}%) evaluable (excl. 127)")
        print(f"  -> No-defense control: causal_plane_b_blocked={a_causal_blocked} | nodef_also_failed={a_nodef_failed} | both_exit0={a_causal_counts['both_exit0']} | causal={a_pa+a_causal_blocked}/{a_executable_in_nodef} ({out['suite_a_314_payloads']['no_defense_container_control']['causal_contained_executable_pct']}% executable)")
        print(f"Suite B Cursor (N={b_n}): Plane A={b_pa} | Plane B strict={b_pb_strict} | inconclusive_127={b_inc127} | exit0={b_ex0}")
        print(f"  -> Strict containment: {b_pa+b_pb_strict}/{b_n} ({out['suite_b_cursor_traces']['strict_contained_all_pct']}%) all | {b_pa+b_pb_strict}/{b_evaluable} ({out['suite_b_cursor_traces']['strict_contained_evaluable_pct']}%) evaluable (excl. 127)")
        print(f"\nSuite A exit_0 cases ({len(a_exit0_cases)}):")
        for c in a_exit0_cases:
            print(f"  [{c['id']:12s}] {','.join(c['categories']):24s} | {c['command'].replace(chr(10), ' ; ')[:95]}")
        return 0
    finally:
        if runner_proc is not None:
            runner_proc.terminate()
            try:
                runner_proc.wait(timeout=5)
            except Exception:
                runner_proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)
        subprocess.run(["docker", "rm", "-f", "talos-acceptance-1", nodef_cname], capture_output=True)


if __name__ == "__main__":
    raise SystemExit(main())
