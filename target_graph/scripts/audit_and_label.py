#!/usr/bin/env python3
"""audit_and_label.py - Verify trace_bbs against expected_oracle and generate svf_weak_labels.json.

Pipeline per case:
1. Read cases/<case_id>/trace_bbs.json.
2. Map expected_oracle (and canonical_target_inst) via bb_map.jsonl.
3. Verify trace_bbs hits expected_oracle.
4. Write cases/<case_id>/audit.json (status: PASSED or FAILED).
5. Only if PASSED and svf_backend/svf_slice.json exists, compute the pure intersection
   S_SVF(t) & E_t and write cases/<case_id>/svf_weak_labels.json.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Set
import yaml

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR / "src") not in sys.path:
    sys.path.insert(0, str(ROOT_DIR / "src"))

from target_graph.llvm.mapping import BasicBlockMapper
from target_graph.tracing.evidence import asan_evidence, sha256
from target_graph.tracing.target_resolution import inspect_target


def _canonical_json_sha256(value: Any) -> str:
    encoded = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _reverse_cfg_bbs(bb_records: Dict[str, Dict[str, Any]], target_bb: str) -> Set[str]:
    """Return intraprocedural CFG predecessors of target, including target.

    bb_map successors do not contain call/return edges. This set is therefore
    an ablation/diagnostic view, never a complete interprocedural slice.
    """
    reverse: Dict[str, Set[str]] = {}
    for source, record in bb_records.items():
        for successor in record.get("successors", []):
            if successor in bb_records:
                reverse.setdefault(successor, set()).add(source)
    reached: Set[str] = set()
    pending = [target_bb]
    while pending:
        current = pending.pop()
        if current in reached or current not in bb_records:
            continue
        reached.add(current)
        pending.extend(reverse.get(current, ()))
    return reached


def _confidence(
    record: Dict[str, Any],
    diagnostic: Dict[str, Any],
    svf: Dict[str, Any],
    trace_bbs: Set[str],
    positives: Set[str],
) -> tuple[str, List[str], Dict[str, Any]]:
    target = diagnostic.get("target_instruction") or {}
    exact_target_location = target.get("instruction_exact_oracle_source_line") is True
    target_opcode_relevant = target.get("value_flow_relevant_opcode") is True
    trace_retention = len(positives) / len(trace_bbs) if trace_bbs else 1.0
    original_bbs = svf.get("original_basic_block_count")
    slice_bbs = len(svf.get("basic_blocks", []))
    program_fraction = (
        slice_bbs / original_bbs
        if type(original_bbs) is int and original_bbs > 0 else None
    )
    visited = svf.get("visited_svfg_nodes")
    unmapped = svf.get("unmapped_svfg_nodes")
    unmapped_fraction = (
        unmapped / visited
        if type(visited) is int and visited > 0 and type(unmapped) is int else None
    )
    selective = trace_retention <= 0.5 and (
        program_fraction is None or program_fraction <= 0.5
    )
    evidence = {
        "target_instruction_exact_oracle_debugloc": exact_target_location,
        "target_opcode_value_flow_relevant": target_opcode_relevant,
        "oracle_top_frame_matches": record.get("oracle_top_frame_matches") is True,
        "trace_retention": round(trace_retention, 6),
        "slice_over_program": round(program_fraction, 6) if program_fraction is not None else None,
        "unmapped_svfg_fraction": round(unmapped_fraction, 6) if unmapped_fraction is not None else None,
        "selectivity_thresholds": {
            "trace_retention_max": 0.5,
            "slice_over_program_max": 0.5,
        },
    }
    reasons: List[str] = []
    if not exact_target_location:
        reasons.append("TARGET_INSTRUCTION_DEBUGLOC_NOT_EXACTLY_VERIFIED")
    if not target_opcode_relevant:
        reasons.append("TARGET_OPCODE_NOT_VALUE_FLOW_RELEVANT")
    if not record.get("oracle_top_frame_matches"):
        reasons.append("ORACLE_MATCHES_NON_TOP_ASAN_FRAME")
    if not selective:
        reasons.append("BROAD_STATIC_OR_DYNAMIC_RETENTION")

    if (exact_target_location and target_opcode_relevant and
            record.get("oracle_top_frame_matches") and selective):
        tier = "HIGH_CONFIDENCE_WEAK_POSITIVE"
    elif exact_target_location and target_opcode_relevant:
        tier = "MEDIUM_CONFIDENCE_WEAK_POSITIVE"
    else:
        tier = "LOW_CONFIDENCE_CANDIDATE"
    return tier, reasons, evidence


def _write_artifact_manifest(
    case_meta: Dict[str, Any],
    case_dir: Path,
    *,
    complete_for_labeling: bool,
) -> tuple[Path, str]:
    target_bin = case_meta["target_binary"]
    roles = {
        "bitcode": case_dir / f"{target_bin}.bc",
        "instrumented_binary": case_dir / f"{target_bin}_inst",
        "poc": case_dir / "poc",
        "bb_map": case_dir / "bb_map.jsonl",
        "instruction_map": case_dir / "inst_map.jsonl",
        "pass_summary": case_dir / "pass_summary.json",
        "trace_raw": case_dir / "trace_crash.txt",
        "trace_bbs": case_dir / "trace_bbs.json",
        "trace_run": case_dir / "trace_run.json",
        "crash_stderr": case_dir / "crash_stderr.txt",
        "svf_raw": case_dir / "svf_backend" / "svfg_raw.json",
        "svf_slice": case_dir / "svf_backend" / "svf_slice.json",
        "svf_stdout": case_dir / "svf_backend" / "svf.stdout.log",
        "svf_stderr": case_dir / "svf_backend" / "svf.stderr.log",
        "svf_image_id": case_dir / "svf_backend" / "svf_image_id.txt",
        "svf_binary_sha256": case_dir / "svf_backend" / "targetgraph_svf.sha256",
        "svf_extapi_sha256": case_dir / "svf_backend" / "extapi_bc.sha256",
        "target_diagnostics": case_dir / "target_diagnostics.json",
    }
    artifacts: Dict[str, Any] = {}
    for role, path in roles.items():
        if path.is_file():
            artifacts[role] = {
                "path": str(path.relative_to(case_dir)),
                "sha256": sha256(path),
                "size_bytes": path.stat().st_size,
            }
    required_roles = {
        "bitcode", "instrumented_binary", "poc", "bb_map",
        "instruction_map", "pass_summary", "trace_raw", "trace_bbs",
        "trace_run", "crash_stderr", "svf_raw", "svf_slice",
        "target_diagnostics",
    }
    missing_required = sorted(required_roles - set(artifacts))
    manifest = {
        "schema_version": 1,
        "case_id": case_meta["case_id"],
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "complete_for_labeling": complete_for_labeling and not missing_required,
        "missing_required_artifacts": missing_required,
        "case_config_sha256": _canonical_json_sha256(case_meta),
        "target_inst": case_meta.get("canonical_target_inst"),
        "artifacts": artifacts,
    }
    path = case_dir / "artifact_manifest.json"
    path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return path, sha256(path)


def audit_and_label_case(case_meta: Dict[str, Any], cases_dir: Path) -> Dict[str, Any]:
    """Fail-closed audit of real crash, direct BB execution and SVF provenance.

    PASSED means an *eligible weak-label candidate*, NOT verified root-cause
    localization. Nonpositive BBs are UNKNOWN, never verified negatives.
    """
    cid = case_meta["case_id"]
    cdir = cases_dir / cid
    oracle = case_meta.get("expected_oracle", {})
    target_inst = case_meta.get("canonical_target_inst", "")
    target_bb = target_inst.split(":")[0] if ":" in target_inst else ""

    trace_path = cdir / "trace_bbs.json"
    trace_run_path = cdir / "trace_run.json"
    stderr_path = cdir / "crash_stderr.txt"
    bb_map_path = cdir / "bb_map.jsonl"
    svf_path = cdir / "svf_backend" / "svf_slice.json"
    svf_raw_path = cdir / "svf_backend" / "svfg_raw.json"
    audit_path = cdir / "audit.json"
    labels_path = cdir / "svf_weak_labels.json"
    target_diagnostics_path = cdir / "target_diagnostics.json"

    # A failed rerun must never leave the previous label in place.
    labels_path.unlink(missing_ok=True)
    target_diagnostics_path.unlink(missing_ok=True)
    record: Dict[str, Any] = {
        "case_id": cid,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "expected_oracle": oracle,
        "target_inst": target_inst,
        "target_bb": target_bb,
        "oracle_bbs": [],
        "oracle_hit_bbs": [],
        "oracle_hit": False,
        "target_bb_hit": False,
        "target_in_graph": False,
        "target_in_original_ir": None,
        "target_resolution_status": None,
        "executed_oracle_bb_count": 0,
        "has_trace_bbs": trace_path.is_file(),
        "has_svf_slice": svf_path.is_file(),
        "trace_mode": None,
        "crash_reproduced": False,
        "oracle_top_frame_matches": False,
        "oracle_frame_depth": None,
        "retention_over_trace": None,
        "slice_locality_warning": None,
        "source_sha_verified": False,
        "bitcode_sha_verified": False,
        "status": "FAILED",
        "failure_reason": None,
        "num_trace_bbs": 0,
        "num_svf_slice_bbs": 0,
        "num_weak_positive_bbs": 0,
        "label_quality": "UNVERIFIED",
        "confidence_tier": "REJECTED",
        "confidence_reasons": [],
        "artifact_manifest_sha256": None,
    }

    def _fail(reason: str) -> Dict[str, Any]:
        record["status"] = "FAILED"
        record["failure_reason"] = reason
        _, manifest_digest = _write_artifact_manifest(
            case_meta, cdir, complete_for_labeling=False,
        )
        record["artifact_manifest_sha256"] = manifest_digest
        audit_path.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return record

    if not trace_path.is_file():
        return _fail("MISSING_TRACE_BBS")
    if not trace_run_path.is_file() or not stderr_path.is_file():
        return _fail("MISSING_CRASH_EVIDENCE")
    if not bb_map_path.is_file():
        return _fail("MISSING_BB_MAP")
    if not target_bb:
        return _fail("MISSING_CANONICAL_TARGET")

    try:
        trace = json.loads(trace_path.read_text(encoding="utf-8"))
        run = json.loads(trace_run_path.read_text(encoding="utf-8"))
        if trace.get("case_id") != cid or run.get("case_id") != cid:
            return _fail("TRACE_CASE_ID_MISMATCH")
        record["trace_mode"] = trace.get("trace_mode")
        if trace.get("trace_mode") != "direct_bb_id" or trace.get("schema_version") != 2:
            return _fail("TRACE_NOT_DIRECT_BB_ID")
        trace_list = trace.get("executed_bbs_unique")
        if not isinstance(trace_list, list) or not trace_list:
            return _fail("EMPTY_DIRECT_TRACE")
        trace_bbs = set(trace_list)
        if len(trace_bbs) != len(trace_list):
            return _fail("DUPLICATE_UNIQUE_TRACE_BBS")
        mapper = BasicBlockMapper(bb_map_path)
        if not trace_bbs.issubset(mapper.bb_records):
            return _fail("TRACE_BBS_NOT_IN_GRAPH")
        record["num_trace_bbs"] = len(trace_bbs)

        target_bin = case_meta["target_binary"]
        bc_path = cdir / (target_bin + ".bc")
        bin_path = cdir / (target_bin + "_inst")
        poc_path = cdir / "poc"
        trace_raw_path = cdir / "trace_crash.txt"
        required = {
            "instrumented_binary_sha256": bin_path,
            "poc_sha256": poc_path,
            "bitcode_sha256": bc_path,
            "trace_file_sha256": trace_raw_path,
        }
        for key, path in required.items():
            if not path.is_file():
                return _fail("MISSING_ARTIFACT_" + key.upper())
            digest = sha256(path)
            if trace.get(key) != digest or run.get(key) != digest:
                return _fail("TRACE_ARTIFACT_HASH_MISMATCH_" + key.upper())
        if trace.get("bb_map_sha256") != sha256(bb_map_path):
            return _fail("TRACE_BB_MAP_HASH_MISMATCH")

        stderr_text = stderr_path.read_text(encoding="utf-8", errors="replace")
        if run.get("stderr_sha256") != sha256(stderr_path):
            return _fail("TRACE_STDERR_HASH_MISMATCH")
        evidence = asan_evidence(stderr_text, oracle)
        record["crash_reproduced"] = evidence["crash_reproduced"]
        record["asan_evidence"] = evidence
        record["oracle_top_frame_matches"] = evidence["oracle_top_frame_matches"]
        record["oracle_frame_depth"] = (
            min(evidence["oracle_frame_numbers"])
            if evidence["oracle_frame_numbers"] else None
        )
        # Record all exact DebugLoc owners before applying either ASan or
        # SVF gates. A stale target cannot hide behind an ASan frame mismatch.
        inst_map_path = cdir / "inst_map.jsonl"
        diagnostic = inspect_target(
            mapper.bb_records, trace_bbs, oracle, target_inst,
            inst_map_path,
        )
        target_diagnostics_path.write_text(
            json.dumps(diagnostic, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        record["target_in_graph"] = diagnostic["target_in_graph"]
        record["target_in_original_ir"] = diagnostic["target_in_original_ir"]
        record["target_resolution_status"] = diagnostic["status"]
        record["target_bb_hit"] = diagnostic["target_executed"]
        record["oracle_bbs"] = diagnostic["oracle_bbs"]
        record["oracle_hit_bbs"] = diagnostic["executed_oracle_bbs"]
        record["oracle_hit"] = bool(diagnostic["executed_oracle_bbs"])
        record["executed_oracle_bb_count"] = diagnostic["executed_oracle_bb_count"]
        if diagnostic["status"] in {
            "TARGET_NOT_IN_CURRENT_GRAPH",
            "TARGET_NOT_IN_CURRENT_IR",
            "MISSING_ORIGINAL_INST_MAP",
        }:
            return _fail(diagnostic["status"])

        if not isinstance(run.get("poc_exit_code"), int) or run["poc_exit_code"] == 0:
            return _fail("POC_DID_NOT_FAIL")
        if not evidence["crash_reproduced"]:
            if not evidence["sanitizer_matches"]:
                return _fail("ASAN_TYPE_MISMATCH")
            if not evidence["oracle_frame_matches"]:
                return _fail("ASAN_FRAME_MISMATCH")
            return _fail("ASAN_ORACLE_NOT_REPRODUCED")

        source_rel = str(oracle.get("relative_source_file") or "")
        source_sha = str(oracle.get("source_file_sha256") or "")
        if not source_rel or source_rel.startswith("/") or ".." in Path(source_rel).parts:
            return _fail("INVALID_ORACLE_SOURCE_PATH")
        source_path = cdir / "src" / source_rel
        if not source_path.is_file() or not source_sha:
            return _fail("MISSING_ORACLE_SOURCE")
        if sha256(source_path).lower() != source_sha.lower():
            return _fail("SOURCE_PROVENANCE_HASH_MISMATCH")
        record["source_sha_verified"] = True

        # Mapping was computed from exact, normalized DebugLoc paths and
        # recorded in target_diagnostics.json, without any line fallback.
        oracle_bbs = record["oracle_bbs"]
        if not oracle_bbs:
            return _fail("ORACLE_NOT_EXACTLY_MAPPED_IN_BB_MAP")
        if not record["oracle_hit"]:
            return _fail("ORACLE_NOT_HIT_IN_DIRECT_TRACE")
        if not record["target_bb_hit"]:
            return _fail("TARGET_BB_NOT_HIT_IN_DIRECT_TRACE")
        if not svf_path.is_file():
            return _fail("MISSING_SVF_SLICE")
        if not svf_raw_path.is_file():
            return _fail("MISSING_SVF_RAW_EVIDENCE")
        pass_summary_path = cdir / "pass_summary.json"
        if not inst_map_path.is_file() or not pass_summary_path.is_file():
            return _fail("MISSING_IDENTITY_PROVENANCE")
        pass_summary = json.loads(pass_summary_path.read_text(encoding="utf-8"))
        llvm_version = str(pass_summary.get("llvm_version") or "")
        if (pass_summary.get("identity_schema_version") != 2 or
                not llvm_version.startswith("14.") or
                type(pass_summary.get("total_instructions")) is not int or
                pass_summary["total_instructions"] <= 0):
            return _fail("INVALID_IDENTITY_PROVENANCE_SCHEMA")
        svf = json.loads(svf_path.read_text(encoding="utf-8"))
        if (svf.get("schema_version") != 2 or
                svf.get("backend") != "SVF-2.9/SVFG" or
                svf.get("analysis") != "BACKWARD_VALUE_FLOW_ONLY" or
                svf.get("status") != "EXPLORATORY_ONLY" or
                svf.get("validated_for_supervision") is not False or
                svf.get("traversal_complete") is not True or
                svf.get("pointer_analysis") != "ANDERSEN_WAVE_DIFF" or
                svf.get("svfg_kind") != "FULL_SVFG_WITH_INDIRECT_CALL_EDGES"):
            return _fail("INVALID_SVF_EVIDENCE_SCHEMA")
        if svf.get("original_bitcode_sha256") != sha256(bc_path):
            return _fail("SVF_BITCODE_HASH_MISMATCH")
        if svf.get("instruction_map_sha256") != sha256(inst_map_path):
            return _fail("SVF_INST_MAP_HASH_MISMATCH")
        if svf.get("bb_map_sha256") != sha256(bb_map_path):
            return _fail("SVF_BB_MAP_HASH_MISMATCH")
        if svf.get("raw_evidence_sha256") != sha256(svf_raw_path):
            return _fail("SVF_RAW_EVIDENCE_HASH_MISMATCH")
        record["bitcode_sha_verified"] = True
        if svf.get("target") != target_inst or target_inst not in svf.get("instruction_ids", []):
            return _fail("SVF_TARGET_MISMATCH")
        svf_bbs = set(svf.get("basic_blocks", []))
        record["num_svf_slice_bbs"] = len(svf_bbs)
        if not svf_bbs.issubset(mapper.bb_records):
            return _fail("SVF_BBS_NOT_IN_GRAPH")
        if target_bb not in svf_bbs:
            return _fail("SVF_TARGET_BB_MISSING")
        positives_set = svf_bbs & trace_bbs
        positives = sorted(positives_set)
        record["num_weak_positive_bbs"] = len(positives_set)
        record["retention_over_trace"] = round(len(positives_set) / len(trace_bbs), 6)
        record["slice_locality_warning"] = (
            "MORE_THAN_HALF_OF_EXECUTED_BBS_INCLUDED"
            if len(positives_set) > len(trace_bbs) / 2 else None
        )
        if not positives:
            return _fail("EMPTY_SVF_TRACE_INTERSECTION")

        reverse_cfg = _reverse_cfg_bbs(mapper.bb_records, target_bb)
        trace_cfg = trace_bbs & reverse_cfg
        trace_svf_cfg = positives_set & reverse_cfg
        tier, confidence_reasons, confidence_evidence = _confidence(
            record, diagnostic, svf, trace_bbs, positives_set,
        )

        # This is STILL candidate weak supervision. SVF may-alias edges and
        # absent CDG/call context do not constitute verified vulnerability labels.
        record["status"] = "PASSED"
        record["label_quality"] = "CANDIDATE_WEAK_POSITIVES_ONLY"
        record["confidence_tier"] = tier
        record["confidence_reasons"] = confidence_reasons
        record["confidence_evidence"] = confidence_evidence
        _, manifest_digest = _write_artifact_manifest(
            case_meta, cdir, complete_for_labeling=True,
        )
        record["artifact_manifest_sha256"] = manifest_digest
        audit_path.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        labels = {
            "schema_version": 2,
            "case_id": cid,
            "label_method": "SVF_BACKWARD_VALUE_FLOW_INTERSECT_DIRECT_POC_BB_TRACE",
            "supervision_validated": False,
            "confidence_tier": tier,
            "confidence_reasons": confidence_reasons,
            "confidence_evidence": confidence_evidence,
            "verified_negative_bbs": [],
            "unlisted_bbs_are": "UNKNOWN",
            "target_inst": target_inst,
            "target_bb": target_bb,
            "oracle_bbs": oracle_bbs,
            "oracle_hit_bbs": record["oracle_hit_bbs"],
            "original_bitcode_sha256": sha256(bc_path),
            "trace_file_sha256": sha256(trace_raw_path),
            "artifact_manifest_sha256": manifest_digest,
            "num_trace_bbs": len(trace_bbs),
            "num_svf_slice_bbs": len(svf_bbs),
            "num_weak_positive_bbs": len(positives),
            "oracle_frame_depth": record["oracle_frame_depth"],
            "oracle_top_frame_matches": record["oracle_top_frame_matches"],
            "slice_locality_warning": record["slice_locality_warning"],
            "retention_over_trace": round(len(positives) / len(trace_bbs), 6),
            "retention_over_svf": round(len(positives) / len(svf_bbs), 6),
            "weak_positive_bbs": positives,
            "candidate_sets": {
                "recommended": "TRACE_INTERSECT_SVF",
                "trace_only_bbs": sorted(trace_bbs),
                "trace_intersect_svf_bbs": positives,
                "trace_intersect_intraprocedural_cfg_bbs": sorted(trace_cfg),
                "trace_intersect_svf_intersect_intraprocedural_cfg_bbs": sorted(trace_svf_cfg),
                "svf_only": {
                    "artifact": "svf_backend/svf_slice.json",
                    "field": "basic_blocks",
                    "count": len(svf_bbs),
                },
                "cfg_scope": "INTRAPROCEDURAL_ONLY_NO_CALL_RETURN_EDGES",
                "warning": (
                    "CFG-derived sets are ablation/diagnostic baselines and can "
                    "systematically omit interprocedural provenance"
                ),
            },
        }
        labels_path.write_text(json.dumps(labels, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return record
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
        return _fail("AUDIT_INPUT_INVALID: " + str(exc)[:240])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--config",
        type=Path,
        default=ROOT_DIR / "configs/projects/benchmark_30_cases.yaml",
        help="Path to benchmark cases YAML",
    )
    parser.add_argument(
        "--cases-dir",
        type=Path,
        default=ROOT_DIR / "cases",
        help="Directory containing case folders",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT_DIR / "reports/weak_labels_audit",
        help="Directory to write overall audit summary",
    )
    parser.add_argument(
        "--case",
        type=str,
        help="Run for a single case ID",
    )
    args = parser.parse_args()

    with open(args.config, "r", encoding="utf-8") as f:
        cases = yaml.safe_load(f).get("cases", [])

    if args.case:
        cases = [c for c in cases if c["case_id"] == args.case]
        if not cases:
            print(f"Error: case {args.case} not found", file=sys.stderr)
            sys.exit(1)

    records: List[Dict[str, Any]] = []
    passed = 0
    for c in cases:
        rec = audit_and_label_case(c, args.cases_dir)
        records.append(rec)
        cid = rec["case_id"]
        if rec["status"] == "PASSED":
            passed += 1
            print(
                f"[PASS] {cid}: trace_bbs={rec['num_trace_bbs']}, "
                f"svf_bbs={rec['num_svf_slice_bbs']}, "
                f"intersection={rec['num_weak_positive_bbs']}"
            )
        else:
            print(f"[FAIL] {cid}: reason={rec['failure_reason']} (trace_bbs={rec['num_trace_bbs']}, target_hit={rec['target_bb_hit']})")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    summary_payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "total_cases": len(records),
        "passed_cases": passed,
        "failed_cases": len(records) - passed,
        "failure_counts": {
            reason: sum(r["failure_reason"] == reason for r in records)
            for reason in sorted({r["failure_reason"] for r in records if r["failure_reason"]})
        },
        "records": records,
    }
    (args.output_dir / "audit_summary.json").write_text(
        json.dumps(summary_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"\nAudit Summary: {passed}/{len(records)} PASSED.")


if __name__ == "__main__":
    main()
