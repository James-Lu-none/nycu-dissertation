#!/usr/bin/env python3
"""evaluate_patched.py - Run PoCs against patched binaries and compare traces/crashes."""
from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import yaml

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "src"))

from target_graph.tracing.sanitizer import parse_sanitizer_output
from target_graph.tracing.symbolizer import trace_to_basic_blocks
from target_graph.tracing.validate import RunResult, verify_poc_reproducibility


def run_patched_case(
    case: Dict[str, Any],
    patched_sid: Optional[str],
    cases_dir: Path,
    artifacts_dir: Path,
    image: str = "target-graph:llvm14",
    timeout_sec: int = 20,
) -> Dict[str, Any]:
    cid = case["case_id"]
    tbin = case["target_binary"]
    cdir = cases_dir / cid
    pdir = cdir / "patched"
    pdir.mkdir(parents=True, exist_ok=True)

    result: Dict[str, Any] = {
        "case_id": cid,
        "vulnerable_source_id": case["source_id"],
        "patched_source_id": patched_sid,
        "target_binary": tbin,
        "status": "NO_PATCH_BUILD",
        "repro_status": "no_patch_build",
        "is_fixed_safe": None,
        "vulnerable_sanitizer": None,
        "patched_sanitizer": None,
        "patched_exit_code": None,
        "vuln_trace_bbs": None,
        "patched_trace_bbs": None,
    }

    if not patched_sid:
        return result

    inst_bin = artifacts_dir / patched_sid / tbin / f"{tbin}_inst"
    bb_map_path = artifacts_dir / patched_sid / tbin / "bb_map.jsonl"
    if not inst_bin.is_file() or not bb_map_path.is_file():
        return result

    # Load vulnerable run result for verify_poc_reproducibility
    vuln_run_json = cdir / "trace_run.json"
    vuln_stderr_path = cdir / "crash_stderr.txt"
    vuln_trace_bbs_path = cdir / "trace_bbs.json"
    vuln_exit = 1
    vuln_stderr = vuln_stderr_path.read_text(errors="replace") if vuln_stderr_path.is_file() else ""
    vuln_san_rep = parse_sanitizer_output(vuln_stderr)
    if vuln_run_json.is_file():
        vr = json.loads(vuln_run_json.read_text())
        vuln_exit = int(vr.get("poc_exit_code") or 1)
        result["vulnerable_sanitizer"] = vr.get("sanitizer_actual")
    if vuln_trace_bbs_path.is_file():
        vtb = json.loads(vuln_trace_bbs_path.read_text())
        result["vuln_trace_bbs"] = len(vtb.get("executed_bbs_unique") or [])

    # Build container command
    c_bin = f"/workspace/build_artifacts/{patched_sid}/{tbin}/{tbin}_inst"
    c_poc = f"/workspace/cases/{cid}/poc"
    c_trace = f"/workspace/cases/{cid}/patched/trace_crash.txt"
    c_stderr = f"/workspace/cases/{cid}/patched/crash_stderr.txt"
    c_exit = f"/workspace/cases/{cid}/patched/trace_exit_code.txt"

    cmd_parts = [
        arg.replace("{binary}", c_bin).replace("{poc}", c_poc)
        for arg in (case.get("poc_cmd") or ["{binary}", "{poc}"])
    ]
    quoted = " ".join(f'"{x}"' if " " in x else x for x in cmd_parts)
    stdin_redir = f' < "{c_poc}"' if case.get("poc_stdin") else ""

    inner = (
        f"export TARGET_GRAPH_TRACE_FILE='{c_trace}'; "
        f"export ASAN_OPTIONS='detect_leaks=0:symbolize=1'; "
        f"timeout {timeout_sec} {quoted}{stdin_redir} >/dev/null 2>'{c_stderr}'; "
        f"echo $? > '{c_exit}'"
    )

    subprocess.run(
        [
            "docker", "run", "--rm",
            "--user", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{ROOT_DIR}:/workspace",
            image, "bash", "-c", inner,
        ],
        capture_output=True,
        text=True,
    )

    p_exit = int(Path(pdir / "trace_exit_code.txt").read_text().strip()) if (pdir / "trace_exit_code.txt").is_file() else -1
    p_stderr = (pdir / "crash_stderr.txt").read_text(errors="replace") if (pdir / "crash_stderr.txt").is_file() else ""
    p_san_rep = parse_sanitizer_output(p_stderr)

    # Symbolize patched trace BBs if trace file exists
    p_trace_path = pdir / "trace_crash.txt"
    p_bbs: List[str] = []
    if p_trace_path.is_file() and p_trace_path.stat().st_size > 0:
        ordered_bbs = trace_to_basic_blocks(p_trace_path)
        p_bbs = list(dict.fromkeys(ordered_bbs))
        (pdir / "trace_bbs.json").write_text(
            json.dumps(
                {
                    "case_id": cid,
                    "patched_source_id": patched_sid,
                    "num_executed_bbs": len(p_bbs),
                    "executed_bbs_unique": p_bbs,
                    "executed_bbs_ordered": ordered_bbs,
                },
                indent=2,
            )
        )

    vul_runs = [RunResult(exit_code=vuln_exit, stdout="", stderr=vuln_stderr, trace_file_path=None, sanitizer_report=vuln_san_rep)]
    fix_runs = [RunResult(exit_code=p_exit, stdout="", stderr=p_stderr, trace_file_path=str(p_trace_path), sanitizer_report=p_san_rep)]
    repro = verify_poc_reproducibility(vul_runs, fix_runs, min_repro_count=1)

    result.update({
        "status": "OK" if p_exit != 124 else "TIMEOUT",
        "repro_status": repro.status,
        "is_fixed_safe": repro.is_fixed_safe,
        "patched_sanitizer": repro.fixed_error_type,
        "patched_exit_code": p_exit,
        "patched_trace_bbs": len(p_bbs),
    })
    (pdir / "patched_run.json").write_text(json.dumps(result, indent=2))
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate PoCs on patched builds.")
    parser.add_argument("--config", default=str(ROOT_DIR / "configs/projects/benchmark_100_cases.yaml"))
    parser.add_argument("--patched-sources", default=str(ROOT_DIR / "configs/projects/patched_sources.yaml"))
    parser.add_argument("--jobs", "-j", type=int, default=6)
    parser.add_argument("--timeout-sec", type=int, default=20)
    args = parser.parse_args()

    cases = yaml.safe_load(Path(args.config).read_text())["cases"]
    p_cfg = yaml.safe_load(Path(args.patched_sources).read_text())
    pmap = p_cfg.get("patched_mapping", {})

    cases_dir = ROOT_DIR / "cases"
    artifacts_dir = ROOT_DIR / "build_artifacts"
    out_dir = ROOT_DIR / "reports" / "patched_evaluation"
    out_dir.mkdir(parents=True, exist_ok=True)

    results: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=args.jobs) as ex:
        futs = {
            ex.submit(run_patched_case, c, pmap.get(c["source_id"]), cases_dir, artifacts_dir, "target-graph:llvm14", args.timeout_sec): c["case_id"]
            for c in cases
        }
        for i, fut in enumerate(as_completed(futs), 1):
            r = fut.result()
            results.append(r)
            print(f"[{i:03d}/{len(cases)}] {r['case_id']} -> {r['repro_status']} (patch_exit={r['patched_exit_code']}, patch_san={r['patched_sanitizer']}, patch_bbs={r['patched_trace_bbs']})", flush=True)

    results.sort(key=lambda x: x["case_id"])
    summary_counts: Dict[str, int] = {}
    for r in results:
        summary_counts[r["repro_status"]] = summary_counts.get(r["repro_status"], 0) + 1

    summary = {"total_cases": len(results), "counts": summary_counts, "cases": results}
    (out_dir / "patched_summary.json").write_text(json.dumps(summary, indent=2))
    with open(out_dir / "patched_summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(results[0].keys()))
        w.writeheader()
        w.writerows(results)

    print("\n=== Patched Evaluation Summary ===")
    for k, v in sorted(summary_counts.items()):
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
