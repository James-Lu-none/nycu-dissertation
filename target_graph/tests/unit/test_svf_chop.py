"""Trace-anchor glue around the upstream SVF SrcSnkDDA chop engine."""
from __future__ import annotations

import json

import pytest

from target_graph.svf.chop import SVF_COMMIT, discover_anchors, validate_chops


def _write_jsonl(path, rows):
    path.write_text(
        "".join(json.dumps(row) + "\n" for row in rows),
        encoding="utf-8",
    )


@pytest.fixture()
def chop_case(tmp_path):
    case = tmp_path / "case"
    case.mkdir()
    caller = "1111222233334444"
    producer = "5555666677778888"
    target = "aaaabbbbccccdddd"
    (case / "prog.bc").write_bytes(b"bitcode")
    (case / "trace_crash.txt").write_text(
        f"0: {producer}\n1: {caller}\n2: {target}\n"
        f"3: {caller}\n4: {target}\n",
        encoding="utf-8",
    )
    _write_jsonl(case / "bb_map.jsonl", [
        {"bb_id": producer, "function": "parse"},
        {"bb_id": caller, "function": "caller"},
        {"bb_id": target, "function": "shared_sink"},
    ])
    _write_jsonl(case / "inst_map.jsonl", [
        {"inst_id": producer + ":0", "bb_id": producer,
         "function": "parse", "opcode": "load"},
        {"inst_id": caller + ":0", "bb_id": caller,
         "function": "caller", "opcode": "call"},
        {"inst_id": target + ":0", "bb_id": target,
         "function": "shared_sink", "opcode": "store"},
    ])
    (case / "svf_backend").mkdir()
    (case / "svf_backend" / "svf_slice.json").write_text(json.dumps({
        "schema_version": 2,
        "target": target + ":0",
        "instruction_ids": [producer + ":0", caller + ":0", target + ":0"],
    }), encoding="utf-8")
    return case, caller, producer, target


def test_discovery_keeps_sink_and_uses_last_target_occurrence(chop_case):
    case, caller, producer, target = chop_case
    result = discover_anchors(
        case, target + ":0", lookback_events=4, max_anchors=4,
    )
    assert result["target_trace_event_index"] == 4
    assert result["automatic_target_relocation"] is False
    assert result["anchors"][0]["instruction_id"] == caller + ":0"
    assert result["anchors"][0]["category"] == "FUNCTION_TRANSITION_CALLSITE"
    assert all(row["instruction_id"] != target + ":0" for row in result["anchors"])


def test_finish_binds_native_chop_to_trace_and_maps(chop_case, tmp_path):
    case, caller, _, target = chop_case
    anchors = discover_anchors(case, target + ":0", max_anchors=1)
    anchors_path = tmp_path / "anchors.json"
    anchors_path.write_text(json.dumps(anchors), encoding="utf-8")
    source = caller + ":0"
    raw = {
        "schema_version": 1,
        "backend": "SVF-2.9/SrcSnkDDA",
        "svf_commit": SVF_COMMIT,
        "analysis": "CONTEXT_MATCHED_SOURCE_SINK_VALUE_FLOW_CHOP",
        "chop_core": "UPSTREAM_SVF_SRCSNKDDA",
        "context_sensitive": True,
        "context_limit": 3,
        "observed_call_stack_restricted": False,
        "control_dependencies_included": False,
        "status": "EXPERIMENTAL_ABLATION_ONLY",
        "traversal_complete": True,
        "target": target + ":0",
        "requested_source_instructions": [source],
        "anchors": [{
            "source_instruction_id": source,
            "source_resolved": True,
            "source_seed_svfg_ids": [1],
            "sink_reachable": True,
            "reached_sink_svfg_ids": [2],
            "forward_svfg_nodes": 8,
            "chop_svfg_nodes": 3,
            "basic_blocks": [caller, target],
        }],
    }
    raw_path = tmp_path / "raw.json"
    raw_path.write_text(json.dumps(raw), encoding="utf-8")
    result = validate_chops(case, anchors_path, raw_path)
    assert result["recommended_for_training"] is False
    assert result["reachable_anchor_count"] == 1
    assert result["smallest_reachable_chop"]["trace_intersect_chop_bbs"] == [
        caller, target,
    ]

    raw["observed_call_stack_restricted"] = True
    raw_path.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ValueError, match="invalid native chop evidence"):
        validate_chops(case, anchors_path, raw_path)


def test_discovery_rejects_unexecuted_target(chop_case):
    case, _, _, _ = chop_case
    with pytest.raises(ValueError, match="target BB was not observed"):
        discover_anchors(case, "ffffffffffffffff:0")
