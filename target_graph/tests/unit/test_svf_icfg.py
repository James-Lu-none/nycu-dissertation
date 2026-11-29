"""Evidence validation for the upstream-SVF ICFG sidecar."""
from __future__ import annotations

import copy
import json

import pytest

from target_graph.svf.icfg import validate_icfg
from target_graph.svf.validate import SVF_COMMIT


@pytest.fixture()
def icfg_example(tmp_path):
    inst_map = tmp_path / "inst_map.jsonl"
    inst_map.write_text(
        '{"inst_id":"caller:0","bb_id":"caller","opcode":"call"}\n'
        '{"inst_id":"target:0","bb_id":"target","opcode":"load"}\n',
        encoding="utf-8",
    )
    bb_map = tmp_path / "bb_map.jsonl"
    bb_map.write_text(
        '{"bb_id":"caller"}\n{"bb_id":"target"}\n', encoding="utf-8"
    )
    bitcode = tmp_path / "program.bc"
    bitcode.write_bytes(b"bitcode")
    raw = {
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
        "target": "target:0",
        "target_seed_icfg_ids": [3],
        "icfg_total_nodes": 10,
        "visited_icfg_nodes": 3,
        "mapped_icfg_nodes": 2,
        "unmapped_icfg_nodes": 1,
        "traversed_edges": 2,
        "edge_kind_counts": {"CALL": 1, "INTRA": 1},
        "max_nodes_budget": 100,
        "max_edges_budget": 100,
        "instruction_ids": ["caller:0", "target:0"],
        "basic_blocks": ["caller", "target"],
        "icfg_nodes": [
            {"icfg_id": 1, "kind": "CALL_SITE", "function": "main",
             "instruction_id": "caller:0", "bb_id": "caller"},
            {"icfg_id": 2, "kind": "FUNCTION_ENTRY", "function": "sink",
             "instruction_id": None, "bb_id": None},
            {"icfg_id": 3, "kind": "INTRA", "function": "sink",
             "instruction_id": "target:0", "bb_id": "target"},
        ],
        "icfg_edges": [
            {"src_icfg_id": 1, "dst_icfg_id": 2, "kind": "CALL",
             "callsite_instruction_id": "caller:0",
             "analysis_status": "static_may"},
            {"src_icfg_id": 2, "dst_icfg_id": 3, "kind": "INTRA",
             "callsite_instruction_id": None,
             "analysis_status": "static_may"},
        ],
    }
    raw_path = tmp_path / "raw.json"
    raw_path.write_text(json.dumps(raw), encoding="utf-8")
    return inst_map, bb_map, bitcode, raw_path, raw


def test_accepts_exact_context_insensitive_icfg_evidence(icfg_example):
    inst_map, bb_map, bitcode, raw_path, _ = icfg_example
    result = validate_icfg(
        inst_map, raw_path, "target:0", bitcode, bb_map=bb_map
    )
    assert result["basic_blocks"] == ["caller", "target"]
    assert result["edge_kind_counts"] == {"CALL": 1, "INTRA": 1}
    assert result["recommended_for_training"] is False
    assert result["callsite_balanced"] is False


@pytest.mark.parametrize("field,value", [
    ("context_sensitive", True),
    ("callsite_balanced", True),
    ("observed_call_stack_restricted", True),
    ("value_flow_included", True),
    ("status", "TRAINING_LABEL"),
])
def test_rejects_semantic_overclaim(icfg_example, field, value):
    inst_map, bb_map, bitcode, raw_path, raw = icfg_example
    changed = copy.deepcopy(raw)
    changed[field] = value
    raw_path.write_text(json.dumps(changed), encoding="utf-8")
    with pytest.raises(ValueError, match="overclaimed"):
        validate_icfg(inst_map, raw_path, "target:0", bitcode, bb_map=bb_map)


def test_rejects_unpaired_or_unknown_callsite_identity(icfg_example):
    inst_map, bb_map, bitcode, raw_path, raw = icfg_example
    changed = copy.deepcopy(raw)
    changed["icfg_edges"][0]["callsite_instruction_id"] = "unknown:0"
    raw_path.write_text(json.dumps(changed), encoding="utf-8")
    with pytest.raises(ValueError, match="known callsite"):
        validate_icfg(inst_map, raw_path, "target:0", bitcode, bb_map=bb_map)
