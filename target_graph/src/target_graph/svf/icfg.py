"""Fail-closed validation for upstream-SVF ICFG reachability evidence."""
from __future__ import annotations

import argparse
import json
import os
from collections import Counter
from pathlib import Path
from typing import Any

from target_graph.svf.validate import SVF_COMMIT, preflight, sha256_file


EDGE_KINDS = frozenset({"INTRA", "CALL", "RETURN"})


def validate_icfg(
    inst_map: Path,
    raw_path: Path,
    target: str,
    source_bc: Path,
    *,
    bb_map: Path | None = None,
) -> dict[str, Any]:
    """Validate identities and semantics without promoting ICFG reachability."""
    original = preflight(inst_map, target, bb_map=bb_map)
    raw = json.loads(raw_path.read_text(encoding="utf-8"))
    required = {
        "schema_version": 1,
        "backend": "SVF-2.9/ICFG",
        "svf_commit": SVF_COMMIT,
        "pointer_analysis": "ANDERSEN_WAVE_DIFF",
        "icfg_kind": "SVF_ICFG_WITH_PTA_RESOLVED_INDIRECT_CALLS",
        "analysis": "CONTEXT_INSENSITIVE_BACKWARD_ICFG_REACHABILITY",
        "status": "EXPERIMENTAL_ABLATION_ONLY",
        "target_site_verified": False,
        "context_sensitive": False,
        "callsite_balanced": False,
        "observed_call_stack_restricted": False,
        "control_flow_included": True,
        "value_flow_included": False,
        "traversal_complete": True,
    }
    if not isinstance(raw, dict) or any(raw.get(k) != v for k, v in required.items()):
        raise ValueError("invalid or semantically overclaimed SVF ICFG evidence")
    if raw.get("target") != target:
        raise ValueError("SVF ICFG target mismatch")

    nodes = raw.get("icfg_nodes")
    edges = raw.get("icfg_edges")
    if not isinstance(nodes, list) or not nodes or not isinstance(edges, list):
        raise ValueError("SVF ICFG evidence has invalid node/edge collections")
    by_id: dict[int, dict[str, Any]] = {}
    mapped_instructions: set[str] = set()
    for node in nodes:
        if not isinstance(node, dict):
            raise ValueError("invalid ICFG node record")
        node_id = node.get("icfg_id")
        if type(node_id) is not int or node_id < 0 or node_id in by_id:
            raise ValueError("invalid or duplicate ICFG node ID")
        by_id[node_id] = node
        instruction = node.get("instruction_id")
        bb_id = node.get("bb_id")
        if instruction is None:
            if bb_id is not None:
                raise ValueError("unmapped ICFG node asserts a BB identity")
            continue
        if instruction not in original:
            raise ValueError(f"unknown ICFG instruction identity: {instruction!r}")
        if bb_id != original[instruction]["bb_id"]:
            raise ValueError("ICFG instruction mapped to the wrong canonical BB")
        mapped_instructions.add(instruction)

    if target not in mapped_instructions:
        raise ValueError("target is absent from mapped ICFG reachability evidence")
    seeds = raw.get("target_seed_icfg_ids")
    if not isinstance(seeds, list) or not seeds or any(
        type(seed) is not int
        or seed not in by_id
        or by_id[seed].get("instruction_id") != target
        for seed in seeds
    ):
        raise ValueError("target ICFG seeds do not map to the requested instruction")

    counts: Counter[str] = Counter()
    for edge in edges:
        if not isinstance(edge, dict):
            raise ValueError("invalid ICFG edge record")
        if edge.get("src_icfg_id") not in by_id or edge.get("dst_icfg_id") not in by_id:
            raise ValueError("dangling ICFG edge")
        kind = edge.get("kind")
        if kind not in EDGE_KINDS or edge.get("analysis_status") != "static_may":
            raise ValueError("unknown or overconfident ICFG edge semantics")
        callsite = edge.get("callsite_instruction_id")
        if kind in {"CALL", "RETURN"}:
            if not isinstance(callsite, str) or callsite not in original:
                raise ValueError("interprocedural ICFG edge lacks a known callsite")
        elif callsite is not None:
            raise ValueError("intraprocedural ICFG edge unexpectedly has a callsite")
        counts[kind] += 1

    max_nodes = raw.get("max_nodes_budget")
    max_edges = raw.get("max_edges_budget")
    if (
        type(max_nodes) is not int
        or max_nodes <= 0
        or type(max_edges) is not int
        or max_edges <= 0
        or len(nodes) > max_nodes
        or len(edges) > max_edges
    ):
        raise ValueError("invalid or exceeded ICFG traversal budget")
    if raw.get("visited_icfg_nodes") != len(nodes) or raw.get("traversed_edges") != len(edges):
        raise ValueError("ICFG traversal counts are inconsistent")
    if raw.get("mapped_icfg_nodes") != sum(
        node.get("instruction_id") is not None for node in nodes
    ):
        raise ValueError("ICFG mapped-node count mismatch")
    if raw.get("unmapped_icfg_nodes") != sum(
        node.get("instruction_id") is None for node in nodes
    ):
        raise ValueError("ICFG unmapped-node count mismatch")
    if raw.get("edge_kind_counts") != dict(counts):
        raise ValueError("ICFG edge-kind counts are inconsistent")

    basic_blocks = {original[value]["bb_id"] for value in mapped_instructions}
    if set(raw.get("instruction_ids", [])) != mapped_instructions:
        raise ValueError("ICFG instruction projection mismatch")
    if set(raw.get("basic_blocks", [])) != basic_blocks:
        raise ValueError("ICFG BB projection mismatch")

    return {
        **required,
        "recommended_for_training": False,
        "target": target,
        "original_bitcode_sha256": sha256_file(source_bc),
        "instruction_map_sha256": sha256_file(inst_map),
        "bb_map_sha256": sha256_file(bb_map) if bb_map is not None else None,
        "raw_evidence_sha256": sha256_file(raw_path),
        "original_instruction_count": len(original),
        "original_basic_block_count": len({row["bb_id"] for row in original.values()}),
        "icfg_total_nodes": raw.get("icfg_total_nodes"),
        "visited_icfg_nodes": len(nodes),
        "mapped_icfg_nodes": raw["mapped_icfg_nodes"],
        "unmapped_icfg_nodes": raw["unmapped_icfg_nodes"],
        "traversed_edges": len(edges),
        "edge_kind_counts": dict(counts),
        "target_seed_icfg_ids": seeds,
        "max_nodes_budget": max_nodes,
        "max_edges_budget": max_edges,
        "instruction_ids": sorted(mapped_instructions),
        "basic_blocks": sorted(basic_blocks),
        "analysis_limitations": [
            "CALL and RETURN edges are not callsite-balanced",
            "Reverse ICFG reachability is structural, not vulnerability relevance",
            "The result is not restricted to the observed PoC call stack",
            "Canonical BB projection can merge call and return-site instructions",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["preflight", "finish"])
    parser.add_argument("--inst-map", type=Path, required=True)
    parser.add_argument("--target-inst", required=True)
    parser.add_argument("--bb-map", type=Path)
    parser.add_argument("--raw", type=Path)
    parser.add_argument("--source-bc", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.mode == "preflight":
        original = preflight(args.inst_map, args.target_inst, bb_map=args.bb_map)
        print(f"[svf-icfg] preflight OK: {len(original)} tagged instructions")
        return
    if not args.raw or not args.source_bc or not args.output:
        parser.error("finish requires --raw, --source-bc and --output")
    result = validate_icfg(
        args.inst_map,
        args.raw,
        args.target_inst,
        args.source_bc,
        bb_map=args.bb_map,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    temporary = args.output.with_name(args.output.name + ".tmp")
    temporary.write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.replace(temporary, args.output)
    print(
        f"[svf-icfg] {len(result['basic_blocks'])} canonical BBs in backward "
        "ICFG reachability (EXPERIMENTAL_ABLATION_ONLY)"
    )


if __name__ == "__main__":
    main()
