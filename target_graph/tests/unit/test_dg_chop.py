"""Evidence checks for the upstream-DG dependence-chop adapter."""
from __future__ import annotations

import json

import pytest

from target_graph.dg.chop import DG_COMMIT, validate_chops
from target_graph.svf.chop import discover_anchors


def _write_jsonl(path, rows):
    path.write_text(
        "".join(json.dumps(row) + "\n" for row in rows),
        encoding="utf-8",
    )


@pytest.fixture()
def dg_chop_case(tmp_path):
    case = tmp_path / "case"
    case.mkdir()
    source = "1111222233334444"
    target = "aaaabbbbccccdddd"
    (case / "prog.bc").write_bytes(b"bitcode")
    (case / "trace_crash.txt").write_text(
        f"0: {source}\n1: {target}\n", encoding="utf-8"
    )
    _write_jsonl(case / "bb_map.jsonl", [
        {"bb_id": source, "function": "parse"},
        {"bb_id": target, "function": "shared_sink"},
    ])
    _write_jsonl(case / "inst_map.jsonl", [
        {"inst_id": source + ":0", "bb_id": source,
         "function": "parse", "opcode": "load"},
        {"inst_id": target + ":0", "bb_id": target,
         "function": "shared_sink", "opcode": "store"},
    ])
    (case / "svf_backend").mkdir()
    (case / "svf_backend" / "svf_slice.json").write_text(json.dumps({
        "schema_version": 2,
        "target": target + ":0",
        "instruction_ids": [source + ":0", target + ":0"],
    }), encoding="utf-8")
    return case, source, target


def test_finish_accepts_exact_upstream_dg_evidence(dg_chop_case, tmp_path):
    case, source, target = dg_chop_case
    anchors = discover_anchors(case, target + ":0", max_anchors=1)
    anchors_path = tmp_path / "anchors.json"
    anchors_path.write_text(json.dumps(anchors), encoding="utf-8")
    raw = {
        "schema_version": 1,
        "backend": "DG/WalkAndMark",
        "dg_commit": DG_COMMIT,
        "analysis": "INTERPROCEDURAL_DEPENDENCE_GRAPH_CHOP",
        "chop_definition": "DG_FORWARD_SOURCE_INTERSECT_DG_BACKWARD_SINK",
        "chop_core": "UPSTREAM_DG_WALKANDMARK",
        "interprocedural": True,
        "context_sensitive": False,
        "observed_call_stack_restricted": False,
        "control_dependencies_included": True,
        "forward_executable_closure_included": False,
        "status": "EXPERIMENTAL_ABLATION_ONLY",
        "target_resolved": True,
        "target_site_verified": False,
        "traversal_complete": True,
        "target": target + ":0",
        "requested_source_instructions": [source + ":0"],
        "anchors": [{
            "source_instruction_id": source + ":0",
            "source_resolved": True,
            "sink_reachable": True,
            "forward_instruction_count": 2,
            "backward_instruction_count": 2,
            "chop_instruction_count": 2,
            "instruction_ids": [source + ":0", target + ":0"],
            "basic_blocks": [source, target],
        }],
        "union_instruction_ids": [source + ":0", target + ":0"],
        "union_basic_blocks": [source, target],
    }
    raw_path = tmp_path / "raw.json"
    raw_path.write_text(json.dumps(raw), encoding="utf-8")

    result = validate_chops(case, anchors_path, raw_path)
    assert result["recommended_for_training"] is False
    assert result["context_sensitive"] is False
    assert result["reachable_anchor_count"] == 1
    assert result["smallest_reachable_chop"][
        "trace_intersect_chop_bbs"
    ] == [source, target]


def test_finish_rejects_context_sensitive_overclaim(dg_chop_case, tmp_path):
    case, source, target = dg_chop_case
    anchors = discover_anchors(case, target + ":0", max_anchors=1)
    anchors_path = tmp_path / "anchors.json"
    anchors_path.write_text(json.dumps(anchors), encoding="utf-8")
    raw_path = tmp_path / "raw.json"
    raw_path.write_text(json.dumps({
        "schema_version": 1,
        "backend": "DG/WalkAndMark",
        "dg_commit": DG_COMMIT,
        "analysis": "INTERPROCEDURAL_DEPENDENCE_GRAPH_CHOP",
        "chop_definition": "DG_FORWARD_SOURCE_INTERSECT_DG_BACKWARD_SINK",
        "chop_core": "UPSTREAM_DG_WALKANDMARK",
        "interprocedural": True,
        "context_sensitive": True,
        "observed_call_stack_restricted": False,
        "control_dependencies_included": True,
        "forward_executable_closure_included": False,
        "status": "EXPERIMENTAL_ABLATION_ONLY",
        "traversal_complete": True,
        "target": target + ":0",
        "requested_source_instructions": [source + ":0"],
        "anchors": [],
    }), encoding="utf-8")
    with pytest.raises(ValueError, match="invalid native DG chop evidence"):
        validate_chops(case, anchors_path, raw_path)
