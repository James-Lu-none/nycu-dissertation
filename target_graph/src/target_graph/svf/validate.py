"""Fail-closed identity and evidence validation for the SVF-2.9 backend.

The result is ALWAYS exploratory: a native SVFG value-flow traversal is not
the same as a verified vulnerability root-cause slice or a complete PDG.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from typing import Any
from collections import Counter

SVF_COMMIT = "0e56bc038bf207a1ca320b5f5ad241e13ab33e14"


def _records(path: Path) -> dict[str, dict]:
    if not path.is_file():
        raise ValueError(f"Required identity file does not exist: {path}")
    rows: dict[str, dict] = {}
    with path.open(encoding="utf-8") as stream:
        for line_no, text in enumerate(stream, 1):
            if not text.strip():
                continue
            try:
                row = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no}: invalid JSON") from exc
            if not isinstance(row, dict):
                raise ValueError(f"{path}:{line_no}: expected object")
            identity = row.get("inst_id") or row.get("id")
            bb_id = row.get("bb_id")
            if not isinstance(identity, str) or not identity:
                raise ValueError(f"{path}:{line_no}: missing instruction ID")
            if not isinstance(bb_id, str) or not bb_id:
                raise ValueError(f"{path}:{line_no}: missing BB ID")
            if identity.rsplit(":", 1)[0] != bb_id:
                raise ValueError(f"{path}:{line_no}: inconsistent BB identity")
            if identity in rows:
                raise ValueError(f"{path}:{line_no}: duplicate instruction ID {identity}")
            rows[identity] = row
    return rows


def _legacy_bbs(path: Path) -> set[str]:
    blocks: set[str] = set()
    with path.open(encoding="utf-8") as stream:
        for line_no, line in enumerate(stream, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            bb_id = row.get("bb_id")
            if not isinstance(bb_id, str) or not bb_id:
                raise ValueError(f"{path}:{line_no}: invalid BB ID")
            if bb_id in blocks:
                raise ValueError(f"{path}:{line_no}: duplicate BB ID")
            blocks.add(bb_id)
    return blocks
EDGE_KINDS = frozenset({
    "CALL_DIRECT_VALUE_FLOW",
    "RETURN_DIRECT_VALUE_FLOW",
    "CALL_INDIRECT_VALUE_FLOW",
    "RETURN_INDIRECT_VALUE_FLOW",
    "THREAD_INDIRECT_VALUE_FLOW",
    "INTRA_INDIRECT_VALUE_FLOW",
    "INTRA_DIRECT_VALUE_FLOW",
})


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def preflight(
    inst_map: Path,
    target: str,
    *,
    bb_map: Path | None = None,
) -> dict[str, dict]:
    original = _records(inst_map)
    if not original:
        raise ValueError("Original bitcode has no tagged LLVM instructions")

    # Validate WHOLE-BUILD identity before blaming a particular target.
    # An alias case can give the target a valid ID in the wrongly rehashed
    # bitcode even though NONE of its IDs match the saved full graph.
    if bb_map is not None:
        if not bb_map.is_file():
            raise ValueError(f"Missing BB mapping: {bb_map}")
        bbs = _legacy_bbs(bb_map)
        missing = {row["bb_id"] for row in original.values()} - bbs
        if missing:
            raise ValueError(
                f"Original identities not present in bb_map: {len(missing)}. "
                "Compare canonical build_id and module_name in pass_summary.json "
                "before claiming a target-location failure"
            )
    requested_targets = [t.strip() for t in target.split(",") if t.strip()]
    if not any(t in original for t in requested_targets):
        raise ValueError(
            "Selected target instruction was not tagged in the original bitcode; "
            "check whether the target ID came from a relocated/alias build."
        )
    return original


def validate_svf(
    inst_map: Path,
    raw_path: Path,
    target: str,
    source_bc: Path,
    *,
    bb_map: Path | None = None,
) -> dict[str, Any]:
    original = preflight(inst_map, target, bb_map=bb_map)
    raw = json.loads(raw_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("backend") != "SVF-2.9/SVFG":
        raise ValueError("Unexpected SVF backend / invalid raw output")
    if raw.get("schema_version") != 2:
        raise ValueError("Unsupported SVF raw schema version")
    if raw.get("svf_commit") != SVF_COMMIT:
        raise ValueError("Unexpected SVF commit")
    if (raw.get("pointer_analysis") != "ANDERSEN_WAVE_DIFF" or
            raw.get("svfg_kind") != "FULL_SVFG_WITH_INDIRECT_CALL_EDGES"):
        raise ValueError("Unexpected pointer-analysis/SVFG configuration")
    requested_targets = [t.strip() for t in target.split(",") if t.strip()]
    if raw.get("target") not in requested_targets:
        raise ValueError(f"SVF target instruction mismatch: {raw.get('target')} not in {requested_targets}")
    if raw.get("analysis") != "BACKWARD_VALUE_FLOW_ONLY":
        raise ValueError("Unexpected SVF analysis semantics")
    if raw.get("traversal_complete") is not True:
        raise ValueError("SVFG traversal is not explicitly complete")
    if any(raw.get(k) is not False for k in (
        "validated_for_supervision", "target_site_verified",
        "context_sensitive", "control_dependencies_included"
    )):
        raise ValueError("SVF output overclaims verification, context or control dependencies")

    nodes, edges = raw.get("svfg_nodes"), raw.get("svfg_edges")
    if not isinstance(nodes, list) or not nodes:
        raise ValueError("SVFG did not return visited nodes")
    if not isinstance(edges, list):
        raise ValueError("SVFG edges must be a list")
    by_svfg_id: dict[int, dict] = {}
    mapped_instruction_ids: set[str] = set()
    for node in nodes:
        if not isinstance(node, dict):
            raise ValueError("Invalid SVFG node record")
        node_id = node.get("svfg_id")
        if type(node_id) is not int or node_id < 0 or node_id in by_svfg_id:
            raise ValueError("Invalid or duplicated SVFG node ID")
        by_svfg_id[node_id] = node
        inst = node.get("instruction_id")
        bb = node.get("bb_id")
        if inst is not None:
            if not isinstance(inst, str) or inst not in original:
                raise ValueError(f"Unrecognized LLVM instruction identity: {inst!r}")
            if bb != original[inst]["bb_id"]:
                raise ValueError("SVFG instruction mapped to a different original BB")
            mapped_instruction_ids.add(inst)
        elif bb is not None:
            raise ValueError("Unmapped SVFG node has an asserted BB identity")

    resolved_target = raw["target"]
    if resolved_target not in mapped_instruction_ids:
        raise ValueError("Resolved target is absent from SVF value-flow evidence")
    seeds = raw.get("target_seed_svfg_ids")
    if not isinstance(seeds, list) or not seeds or any(
        type(i) is not int or i not in by_svfg_id or
        by_svfg_id[i].get("instruction_id") != resolved_target for i in seeds
    ):
        raise ValueError("Target seeds do not map to requested original instruction")
    candidate_counts = raw.get("candidate_seed_counts")
    if not isinstance(candidate_counts, list) or len(candidate_counts) != len(requested_targets):
        raise ValueError("Missing/incomplete target candidate seed counts")
    seen_candidates: set[str] = set()
    resolved_seed_count = None
    for requested, entry in zip(requested_targets, candidate_counts):
        if (not isinstance(entry, dict) or entry.get("instruction_id") != requested or
                type(entry.get("svfg_seed_count")) is not int or
                entry["svfg_seed_count"] < 0 or requested in seen_candidates):
            raise ValueError("Invalid target candidate seed count record")
        seen_candidates.add(requested)
        if requested == resolved_target:
            resolved_seed_count = entry["svfg_seed_count"]
    if resolved_seed_count != len(seeds):
        raise ValueError("Resolved target seed count does not match target seeds")
    for edge in edges:
        if not isinstance(edge, dict):
            raise ValueError("Invalid SVFG edge record")
        if (edge.get("src_svfg_id") not in by_svfg_id or
                edge.get("dst_svfg_id") not in by_svfg_id):
            raise ValueError("Dangling SVFG value-flow edge")
        if edge.get("kind") not in EDGE_KINDS or edge.get("analysis_status") != "may":
            raise ValueError("Unknown edge semantics or overconfident evidence")

    edge_counts = Counter(edge["kind"] for edge in edges)
    if raw.get("edge_kind_counts") != dict(edge_counts):
        raise ValueError("SVFG edge-kind counts are inconsistent")
    direct_kinds = {
        "CALL_DIRECT_VALUE_FLOW", "RETURN_DIRECT_VALUE_FLOW",
        "INTRA_DIRECT_VALUE_FLOW",
    }
    indirect_kinds = EDGE_KINDS - direct_kinds
    interprocedural_kinds = {
        "CALL_DIRECT_VALUE_FLOW", "RETURN_DIRECT_VALUE_FLOW",
        "CALL_INDIRECT_VALUE_FLOW", "RETURN_INDIRECT_VALUE_FLOW",
    }
    if raw.get("direct_value_flow_edges") != sum(
            edge_counts[kind] for kind in direct_kinds):
        raise ValueError("Direct value-flow edge count mismatch")
    if raw.get("indirect_value_flow_edges") != sum(
            edge_counts[kind] for kind in indirect_kinds):
        raise ValueError("Indirect value-flow edge count mismatch")
    if raw.get("interprocedural_value_flow_edges") != sum(
            edge_counts[kind] for kind in interprocedural_kinds):
        raise ValueError("Interprocedural value-flow edge count mismatch")
    max_nodes = raw.get("max_nodes_budget")
    max_edges = raw.get("max_edges_budget")
    if (type(max_nodes) is not int or max_nodes <= 0 or
            type(max_edges) is not int or max_edges <= 0 or
            len(nodes) > max_nodes or len(edges) > max_edges):
        raise ValueError("Invalid or exceeded SVFG traversal budget")

    bbs = {original[inst]["bb_id"] for inst in mapped_instruction_ids}
    if set(raw.get("instruction_ids", [])) != mapped_instruction_ids:
        raise ValueError("Mismatch between SVFG nodes and instruction list")
    if set(raw.get("basic_blocks", [])) != bbs:
        raise ValueError("Mismatch between mapped SVFG instructions and BB list")
    if raw.get("visited_svfg_nodes") != len(nodes) or raw.get("traversed_edges") != len(edges):
        raise ValueError("SVFG traversal counts are inconsistent")
    if raw.get("mapped_svfg_nodes") != sum(
        node.get("instruction_id") is not None for node in nodes
    ):
        raise ValueError("SVFG mapped-node count mismatch")
    if raw.get("unmapped_svfg_nodes") != sum(
        node.get("instruction_id") is None for node in nodes
    ):
        raise ValueError("SVFG unmapped-node count mismatch")

    return {
        "schema_version": 2,
        "backend": "SVF-2.9/SVFG",
        "svf_commit": SVF_COMMIT,
        "analysis": "BACKWARD_VALUE_FLOW_ONLY",
        "status": "EXPLORATORY_ONLY",
        "validated_for_supervision": False,
        "target_site_verified": False,
        "context_sensitive": False,
        "control_dependencies_included": False,
        "traversal_complete": True,
        "pointer_analysis": raw["pointer_analysis"],
        "svfg_kind": raw["svfg_kind"],
        "target_resolution_policy": raw.get("target_resolution_policy"),
        "target": resolved_target,
        "requested_target_candidates": requested_targets,
        "original_bitcode_sha256": sha256_file(source_bc),
        "instruction_map_sha256": sha256_file(inst_map),
        "bb_map_sha256": sha256_file(bb_map) if bb_map is not None else None,
        "raw_evidence_sha256": sha256_file(raw_path),
        "original_instruction_count": len(original),
        "original_basic_block_count": len({r["bb_id"] for r in original.values()}),
        "svfg_total_nodes": raw.get("svfg_total_nodes"),
        "visited_svfg_nodes": len(nodes),
        "traversed_edges": len(edges),
        "target_seed_svfg_ids": seeds,
        "candidate_seed_counts": candidate_counts,
        "mapped_svfg_nodes": raw["mapped_svfg_nodes"],
        "unmapped_svfg_nodes": raw["unmapped_svfg_nodes"],
        "direct_value_flow_edges": raw["direct_value_flow_edges"],
        "indirect_value_flow_edges": raw["indirect_value_flow_edges"],
        "interprocedural_value_flow_edges": raw["interprocedural_value_flow_edges"],
        "edge_kind_counts": dict(edge_counts),
        "max_nodes_budget": max_nodes,
        "max_edges_budget": max_edges,
        "instruction_ids": sorted(mapped_instruction_ids),
        "basic_blocks": sorted(bbs),
        "unmapped_note": (
            "SVFG phi/memory/call nodes without a unique LLVM instruction "
            "remain in raw SVFG and are not invented as BB-level labels"
        ),
        "analysis_limitations": [
            "SVFG value-flow only: control dependencies are not included",
            "Context-insensitive reverse traversal can mix call contexts",
            "Fault-site/PoC provenance requires separate runtime verification",
            "SVFG membership is not a ground-truth vulnerability label",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["preflight", "finish"])
    parser.add_argument("--inst-map", type=Path, required=True)
    parser.add_argument("--target-inst", required=True)
    parser.add_argument("--raw", type=Path)
    parser.add_argument("--source-bc", type=Path)
    parser.add_argument("--bb-map", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    kwargs = {"bb_map": args.bb_map}
    if args.mode == "preflight":
        original = preflight(args.inst_map, args.target_inst, **kwargs)
        print(f"[svf] preflight OK: {len(original)} tagged original instructions")
        return
    if not args.raw or not args.source_bc or not args.output:
        parser.error("finish requires --raw, --source-bc and --output")
    result = validate_svf(
        args.inst_map, args.raw, args.target_inst, args.source_bc, **kwargs
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    tmp = args.output.with_name(args.output.name + ".tmp")
    tmp.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, args.output)
    print(
        f"[svf] {len(result['basic_blocks'])} original BBs in value-flow "
        "candidate set (EXPLORATORY_ONLY, not training labels)"
    )


if __name__ == "__main__":
    main()
