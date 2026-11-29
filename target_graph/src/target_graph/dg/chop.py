"""Validate trace-anchored chops computed by the pinned upstream DG core."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from target_graph.svf.chop import discover_anchors
from target_graph.tracing.evidence import sha256
from target_graph.tracing.symbolizer import parse_trace_bb_ids


DG_COMMIT = "dc3615d03fedfce62f37604b45d22e31c9d7e557"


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


def validate_chops(
    case_dir: Path,
    anchors_path: Path,
    raw_path: Path,
) -> dict[str, Any]:
    """Bind native DG evidence to the trace and canonical LLVM identities."""
    anchors = json.loads(anchors_path.read_text(encoding="utf-8"))
    raw = json.loads(raw_path.read_text(encoding="utf-8"))
    trace_path = case_dir / "trace_crash.txt"
    inst_map_path = case_dir / "inst_map.jsonl"
    bb_map_path = case_dir / "bb_map.jsonl"
    baseline_path = case_dir / "svf_backend" / "svf_slice.json"
    bitcodes = list(case_dir.glob("*.bc"))
    if len(bitcodes) != 1:
        raise ValueError(f"expected one bitcode file, found {len(bitcodes)}")
    for key, path in (
        ("trace_sha256", trace_path),
        ("instruction_map_sha256", inst_map_path),
        ("bb_map_sha256", bb_map_path),
        ("baseline_svf_slice_sha256", baseline_path),
    ):
        if anchors.get(key) != sha256(path):
            raise ValueError(f"anchor artifact hash mismatch: {key}")

    expected_sources = [row["instruction_id"] for row in anchors["anchors"]]
    if (
        raw.get("schema_version") != 1
        or raw.get("backend") != "DG/WalkAndMark"
        or raw.get("dg_commit") != DG_COMMIT
        or raw.get("analysis") != "INTERPROCEDURAL_DEPENDENCE_GRAPH_CHOP"
        or raw.get("chop_definition")
        != "DG_FORWARD_SOURCE_INTERSECT_DG_BACKWARD_SINK"
        or raw.get("chop_core") != "UPSTREAM_DG_WALKANDMARK"
        or raw.get("interprocedural") is not True
        or raw.get("context_sensitive") is not False
        or raw.get("observed_call_stack_restricted") is not False
        or raw.get("control_dependencies_included") is not True
        or raw.get("forward_executable_closure_included") is not False
        or raw.get("status") != "EXPERIMENTAL_ABLATION_ONLY"
        or raw.get("target_resolved") is not True
        or raw.get("target_site_verified") is not False
        or raw.get("traversal_complete") is not True
    ):
        raise ValueError("invalid native DG chop evidence schema")
    if raw.get("target") != anchors.get("target_inst"):
        raise ValueError("native DG chop target mismatch")
    if raw.get("requested_source_instructions") != expected_sources:
        raise ValueError("native DG source ordering mismatch")

    inst_rows = _jsonl(inst_map_path)
    known_inst = {
        str(row.get("inst_id") or row.get("id"))
        for row in inst_rows if row.get("inst_id") or row.get("id")
    }
    known_bbs = {
        str(row["bb_id"]) for row in _jsonl(bb_map_path) if row.get("bb_id")
    }
    trace_bbs = set(parse_trace_bb_ids(trace_path))
    raw_by_source = {
        row.get("source_instruction_id"): row
        for row in raw.get("anchors", []) if isinstance(row, dict)
    }
    raw_anchor_rows = raw.get("anchors")
    if (
        not isinstance(raw_anchor_rows, list)
        or len(raw_anchor_rows) != len(expected_sources)
        or set(raw_by_source) != set(expected_sources)
    ):
        raise ValueError("native DG result has missing or duplicate sources")
    results: list[dict[str, Any]] = []
    union_instructions: set[str] = set()
    union_blocks: set[str] = set()
    for proposal in anchors["anchors"]:
        source = proposal["instruction_id"]
        native = raw_by_source.get(source)
        if native is None:
            raise ValueError(f"native DG result missing source {source}")
        instructions = native.get("instruction_ids")
        blocks = native.get("basic_blocks")
        if not isinstance(instructions, list) or any(
            inst not in known_inst for inst in instructions
        ):
            raise ValueError(f"native DG result has unknown instruction for {source}")
        if not isinstance(blocks, list) or any(bb not in known_bbs for bb in blocks):
            raise ValueError(f"native DG result has unknown BB for {source}")
        projected = sorted({inst.rsplit(":", 1)[0] for inst in instructions})
        if projected != blocks:
            raise ValueError(f"native DG instruction/BB projection mismatch for {source}")
        reachable = native.get("sink_reachable") is True
        if native.get("chop_instruction_count") != len(instructions):
            raise ValueError(f"native DG chop count mismatch for {source}")
        counts = (
            native.get("forward_instruction_count"),
            native.get("backward_instruction_count"),
        )
        if any(not isinstance(value, int) or value < 0 for value in counts):
            raise ValueError(f"native DG result has invalid counts for {source}")
        if reachable and (
            anchors["target_inst"] not in instructions or source not in instructions
        ):
            raise ValueError(f"reachable DG chop omits a criterion for {source}")
        if not reachable and instructions:
            raise ValueError(f"unreachable DG chop is unexpectedly nonempty for {source}")
        if reachable:
            union_instructions.update(instructions)
            union_blocks.update(blocks)
        trace_chop = sorted(set(blocks) & trace_bbs)
        results.append({
            **proposal,
            "source_resolved": native.get("source_resolved") is True,
            "sink_reachable": reachable,
            "forward_instruction_count": native.get(
                "forward_instruction_count"
            ),
            "backward_instruction_count": native.get(
                "backward_instruction_count"
            ),
            "chop_instruction_count": len(instructions),
            "chop_basic_block_count": len(blocks),
            "trace_intersect_chop_bb_count": len(trace_chop),
            "trace_intersect_chop_bbs": trace_chop,
        })

    if raw.get("union_instruction_ids") != sorted(union_instructions):
        raise ValueError("native DG union instruction evidence mismatch")
    if raw.get("union_basic_blocks") != sorted(union_blocks):
        raise ValueError("native DG union BB evidence mismatch")

    reachable_rows = [row for row in results if row["sink_reachable"]]
    reachable_rows.sort(key=lambda row: (
        row["trace_intersect_chop_bb_count"],
        row["trace_event_distance_to_target_bb"],
        row["instruction_id"],
    ))
    return {
        "schema_version": 1,
        "case_id": case_dir.name,
        "analysis": "TRACE_ANCHORED_DG_DEPENDENCE_CHOP_ABLATION",
        "status": "EXPERIMENTAL_ABLATION_ONLY",
        "recommended_for_training": False,
        "automatic_target_relocation": False,
        "target_inst": anchors["target_inst"],
        "interprocedural": True,
        "context_sensitive": False,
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
        "reachable_anchor_count": len(reachable_rows),
        "smallest_reachable_chop": (
            reachable_rows[0] if reachable_rows else None
        ),
        "selection_warning": (
            "The smallest chop is a diagnostic, not a replacement target or "
            "an automatically trainable label. DG's walk is interprocedural "
            "but not call-stack sensitive."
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
