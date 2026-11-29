"""Trace-anchor discovery and validation for upstream SVF SrcSnkDDA chops.

This module is glue.  It does not compute dependence or slicing itself.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from target_graph.tracing.evidence import sha256
from target_graph.tracing.symbolizer import parse_trace_bb_ids


SVF_COMMIT = "0e56bc038bf207a1ca320b5f5ad241e13ab33e14"
VALUE_FLOW_OPCODES = {
    "load", "store", "getelementptr", "call", "invoke", "phi", "select",
    "atomicrmw", "cmpxchg", "extractvalue", "insertvalue",
}
CALL_OPCODES = {"call", "invoke"}


def _jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as source:
        for number, line in enumerate(source, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError(f"{path}:{number}: expected JSON object")
            rows.append(row)
    return rows


def discover_anchors(
    case_dir: Path,
    target_inst: str,
    *,
    lookback_events: int = 512,
    max_anchors: int = 24,
) -> dict[str, Any]:
    """Propose trace-prefix source criteria without moving the crash sink."""
    if lookback_events <= 0 or max_anchors <= 0:
        raise ValueError("lookback_events and max_anchors must be positive")
    target_bb, separator, _ = target_inst.rpartition(":")
    if not separator or not target_bb:
        raise ValueError("target_inst must be BB_ID:ORDINAL")

    trace_path = case_dir / "trace_crash.txt"
    inst_map_path = case_dir / "inst_map.jsonl"
    bb_map_path = case_dir / "bb_map.jsonl"
    baseline_path = case_dir / "svf_backend" / "svf_slice.json"
    for path in (trace_path, inst_map_path, bb_map_path, baseline_path):
        if not path.is_file():
            raise FileNotFoundError(path)

    events = parse_trace_bb_ids(trace_path)
    target_occurrences = [i for i, bb in enumerate(events) if bb == target_bb]
    if not target_occurrences:
        raise ValueError("target BB was not observed in the ordered trace")
    target_index = target_occurrences[-1]

    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    baseline_ids = baseline.get("instruction_ids")
    if (
        baseline.get("schema_version") != 2
        or baseline.get("target") != target_inst
        or not isinstance(baseline_ids, list)
    ):
        raise ValueError("baseline SVF slice does not match the requested target")
    eligible_ids = {value for value in baseline_ids if isinstance(value, str)}

    bb_rows = _jsonl(bb_map_path)
    bb_functions = {
        str(row.get("bb_id")): str(row.get("function") or "")
        for row in bb_rows if row.get("bb_id")
    }
    instructions_by_bb: dict[str, list[dict[str, Any]]] = {}
    all_instruction_ids: set[str] = set()
    for row in _jsonl(inst_map_path):
        inst_id = row.get("inst_id") or row.get("id")
        bb_id = row.get("bb_id")
        if not isinstance(inst_id, str) or not isinstance(bb_id, str):
            continue
        all_instruction_ids.add(inst_id)
        instructions_by_bb.setdefault(bb_id, []).append(row)
    if target_inst not in all_instruction_ids:
        raise ValueError("target instruction is absent from inst_map.jsonl")

    start = max(0, target_index - lookback_events)
    candidates: list[dict[str, Any]] = []
    seen_instructions: set[str] = set()
    for event_index in range(target_index - 1, start - 1, -1):
        bb_id = events[event_index]
        rows = instructions_by_bb.get(bb_id, [])
        next_function = bb_functions.get(events[event_index + 1], "")
        function = bb_functions.get(bb_id, "")
        # A trace event proves only that its BB ran.  Screen its instructions
        # through the already validated full backward slice so that arbitrary
        # neighbours are not promoted to source criteria.
        screened = [
            row for row in rows
            if (row.get("inst_id") or row.get("id")) in eligible_ids
        ]
        calls = [row for row in screened if row.get("opcode") in CALL_OPCODES]
        relevant = [
            row for row in screened
            if row.get("opcode") in VALUE_FLOW_OPCODES and row not in calls
        ]
        if calls and function != next_function:
            selected = calls
            category = "FUNCTION_TRANSITION_CALLSITE"
        elif calls:
            selected = calls
            category = "TRACE_PREFIX_CALLSITE"
        else:
            # One nearest value producer per BB bounds criterion count without
            # pretending that every instruction in a traced BB executed.
            selected = relevant[-1:]
            category = "TRACE_PREFIX_VALUE_FLOW_CANDIDATE"

        for row in reversed(selected):
            inst_id = row.get("inst_id") or row.get("id")
            if not isinstance(inst_id, str) or inst_id == target_inst:
                continue
            if inst_id in seen_instructions:
                continue
            seen_instructions.add(inst_id)
            candidates.append({
                "instruction_id": inst_id,
                "bb_id": bb_id,
                "opcode": row.get("opcode"),
                "function": row.get("function") or function,
                "trace_event_index": event_index,
                "trace_event_distance_to_target_bb": target_index - event_index,
                "category": category,
            })
            if len(candidates) >= max_anchors:
                break
        if len(candidates) >= max_anchors:
            break

    if not candidates:
        raise ValueError("no value-flow source anchor found in trace prefix")
    return {
        "schema_version": 1,
        "case_id": case_dir.name,
        "target_inst": target_inst,
        "target_bb": target_bb,
        "target_trace_event_index": target_index,
        "target_occurrence_policy": "LAST_TARGET_BB_EVENT_BEFORE_CRASH",
        "anchor_policy": (
            "ORDERED_TRACE_PREFIX_INTERSECT_VALIDATED_FULL_SVF_INSTRUCTIONS"
        ),
        "automatic_target_relocation": False,
        "lookback_events": lookback_events,
        "max_anchors": max_anchors,
        "trace_sha256": sha256(trace_path),
        "instruction_map_sha256": sha256(inst_map_path),
        "bb_map_sha256": sha256(bb_map_path),
        "baseline_svf_slice_sha256": sha256(baseline_path),
        "anchors": candidates,
    }


def validate_chops(
    case_dir: Path,
    anchors_path: Path,
    raw_path: Path,
) -> dict[str, Any]:
    """Bind native SrcSnkDDA evidence to trace and LLVM identity artifacts."""
    anchors = json.loads(anchors_path.read_text(encoding="utf-8"))
    raw = json.loads(raw_path.read_text(encoding="utf-8"))
    trace_path = case_dir / "trace_crash.txt"
    inst_map_path = case_dir / "inst_map.jsonl"
    bb_map_path = case_dir / "bb_map.jsonl"
    baseline_path = case_dir / "svf_backend" / "svf_slice.json"
    bitcodes = list(case_dir.glob("*.bc"))
    if len(bitcodes) != 1:
        raise ValueError(f"expected one bitcode file, found {len(bitcodes)}")
    if anchors.get("trace_sha256") != sha256(trace_path):
        raise ValueError("anchor trace hash mismatch")
    if anchors.get("instruction_map_sha256") != sha256(inst_map_path):
        raise ValueError("anchor instruction-map hash mismatch")
    if anchors.get("bb_map_sha256") != sha256(bb_map_path):
        raise ValueError("anchor BB-map hash mismatch")
    if anchors.get("baseline_svf_slice_sha256") != sha256(baseline_path):
        raise ValueError("anchor baseline-SVF hash mismatch")
    expected_sources = [row["instruction_id"] for row in anchors["anchors"]]
    if (
        raw.get("schema_version") != 1
        or raw.get("backend") != "SVF-2.9/SrcSnkDDA"
        or raw.get("svf_commit") != SVF_COMMIT
        or raw.get("analysis")
        != "CONTEXT_MATCHED_SOURCE_SINK_VALUE_FLOW_CHOP"
        or raw.get("chop_core") != "UPSTREAM_SVF_SRCSNKDDA"
        or raw.get("context_sensitive") is not True
        or raw.get("observed_call_stack_restricted") is not False
        or raw.get("control_dependencies_included") is not False
        or raw.get("status") != "EXPERIMENTAL_ABLATION_ONLY"
        or raw.get("traversal_complete") is not True
    ):
        raise ValueError("invalid native chop evidence schema")
    if raw.get("target") != anchors.get("target_inst"):
        raise ValueError("native chop target mismatch")
    if raw.get("requested_source_instructions") != expected_sources:
        raise ValueError("native chop source ordering mismatch")

    known_bbs = {
        str(row["bb_id"]) for row in _jsonl(bb_map_path) if row.get("bb_id")
    }
    trace_bbs = set(parse_trace_bb_ids(trace_path))
    raw_by_source = {
        row.get("source_instruction_id"): row
        for row in raw.get("anchors", []) if isinstance(row, dict)
    }
    results: list[dict[str, Any]] = []
    for proposal in anchors["anchors"]:
        source = proposal["instruction_id"]
        native = raw_by_source.get(source)
        if native is None:
            raise ValueError(f"native result missing source {source}")
        blocks = native.get("basic_blocks")
        if not isinstance(blocks, list) or any(bb not in known_bbs for bb in blocks):
            raise ValueError(f"native result has unknown BB for source {source}")
        trace_chop = sorted(set(blocks) & trace_bbs)
        results.append({
            **proposal,
            "source_resolved": native.get("source_resolved") is True,
            "sink_reachable": native.get("sink_reachable") is True,
            "source_seed_svfg_count": len(native.get("source_seed_svfg_ids", [])),
            "forward_svfg_nodes": native.get("forward_svfg_nodes"),
            "chop_svfg_nodes": native.get("chop_svfg_nodes"),
            "chop_basic_block_count": len(blocks),
            "trace_intersect_chop_bb_count": len(trace_chop),
            "trace_intersect_chop_bbs": trace_chop,
        })

    reachable = [row for row in results if row["sink_reachable"]]
    reachable.sort(key=lambda row: (
        row["trace_intersect_chop_bb_count"],
        row["trace_event_distance_to_target_bb"],
        row["instruction_id"],
    ))
    return {
        "schema_version": 1,
        "case_id": case_dir.name,
        "analysis": "TRACE_ANCHORED_CONTEXT_MATCHED_SVF_CHOP_ABLATION",
        "status": "EXPERIMENTAL_ABLATION_ONLY",
        "recommended_for_training": False,
        "automatic_target_relocation": False,
        "target_inst": anchors["target_inst"],
        "context_limit": raw.get("context_limit"),
        "observed_call_stack_restricted": False,
        "artifacts": {
            "bitcode_sha256": sha256(bitcodes[0]),
            "trace_sha256": sha256(trace_path),
            "instruction_map_sha256": sha256(inst_map_path),
            "bb_map_sha256": sha256(bb_map_path),
            "anchor_evidence_sha256": sha256(anchors_path),
            "raw_chop_evidence_sha256": sha256(raw_path),
            "baseline_svf_slice_sha256": sha256(baseline_path),
        },
        "anchors": results,
        "reachable_anchor_count": len(reachable),
        "smallest_reachable_chop": reachable[0] if reachable else None,
        "selection_warning": (
            "The smallest chop is a diagnostic, not a replacement target. "
            "Slice size alone is not causal evidence."
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    discover = commands.add_parser("discover")
    discover.add_argument("--case-dir", type=Path, required=True)
    discover.add_argument("--target-inst", required=True)
    discover.add_argument("--lookback-events", type=int, default=512)
    discover.add_argument("--max-anchors", type=int, default=24)
    discover.add_argument("--output", type=Path, required=True)
    finish = commands.add_parser("finish")
    finish.add_argument("--case-dir", type=Path, required=True)
    finish.add_argument("--anchors", type=Path, required=True)
    finish.add_argument("--raw", type=Path, required=True)
    finish.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    if args.command == "discover":
        payload = discover_anchors(
            args.case_dir,
            args.target_inst,
            lookback_events=args.lookback_events,
            max_anchors=args.max_anchors,
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(",".join(row["instruction_id"] for row in payload["anchors"]))
    else:
        payload = validate_chops(args.case_dir, args.anchors, args.raw)
        args.output.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )


if __name__ == "__main__":
    main()
