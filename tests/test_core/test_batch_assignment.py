"""Tests for deterministic, conflict-aware manifest assignment."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from re_agent.cli.main import main
from re_agent.core.batch_assignment import assign_batches, rank_key, write_batch_assignments
from re_agent.core.models import FunctionTarget
from re_agent.core.target_plan import TargetPlan


def _plan() -> TargetPlan:
    targets = [
        FunctionTarget("00000100", "", "hot_leaf"),
        FunctionTarget("00000200", "", "unknown_calls"),
        FunctionTarget("00000300", "", "blocked_leaf"),
        FunctionTarget("00000400", "", "page_peer_a"),
        FunctionTarget("00000500", "", "page_peer_b"),
    ]
    evidence = {
        "00000100": {"trace_hits": 20, "callees": 0, "instruction_count": 5},
        "00000200": {"trace_hits": 200, "instruction_count": 1},
        "00000300": {"trace_hits": 20, "callees": [], "instruction_count": 5,
                     "translation_status": "blocked", "blocking_forms": ["x87"]},
        "00000400": {"trace_hits": 4, "callees": 0, "instruction_count": 8,
                     "emitted_source": "code_page_1.cpp"},
        "00000500": {"trace_hits": 3, "callees": 0, "instruction_count": 9,
                     "emitted_source": "CODE_PAGE_1.cpp"},
    }
    return TargetPlan("a" * 64, [target.address for target in targets], targets, evidence=evidence)


def test_rank_is_explicit_stable_and_favors_known_leaf() -> None:
    plan = _plan()
    ordered = sorted(plan.functions, key=lambda target: rank_key(target, plan.evidence[target.address]))
    assert [target.address for target in ordered[:3]] == ["00000300", "00000100", "00000400"]
    assert ordered[-1].address == "00000200"


def test_assignment_is_deterministic_and_does_not_split_conflicts() -> None:
    first = assign_batches(_plan(), workers=2, max_functions=3)
    second = assign_batches(_plan(), workers=2, max_functions=3)
    assert [[target.address for target in values] for values in first["workers"]] == [
        [target.address for target in values] for values in second["workers"]
    ]
    owners = {target.address: worker for worker, values in enumerate(first["workers"]) for target in values}
    assert owners["00000400"] == owners["00000500"]
    assert not first["unassigned"]


def test_nested_win2win_metrics_rank_hot_context_and_co_locate_code_page() -> None:
    hot = FunctionTarget("00000600", "", "hot")
    peer = FunctionTarget("00000700", "", "peer")
    cold = FunctionTarget("00000800", "", "cold")
    plan = TargetPlan("a" * 64, [hot.address], [cold, peer, hot], evidence={
        hot.address: {"context": {"function": {"callees": [], "callers": ["1", "2"]}, "win2win": {
            "trace_hits": 50, "admitted_instructions": 4, "translation_status": "admitted",
            "code_page": "code_page_9.cpp",
        }}},
        peer.address: {"context": {"function": {"callees": []}, "win2win": {
            "trace_hits": 1, "admitted_instructions": 5, "code_page": "CODE_PAGE_9.cpp",
        }}},
        cold.address: {"context": {"function": {"callees": []}, "win2win": {
            "trace_hits": 0, "admitted_instructions": 1,
        }}},
    })
    assert rank_key(hot, plan.evidence[hot.address]) < rank_key(cold, plan.evidence[cold.address])
    allocation = assign_batches(plan, workers=2, max_functions=2)
    owners = {target.address: worker for worker, values in enumerate(allocation["workers"]) for target in values}
    assert owners[hot.address] == owners[peer.address]


def test_oversize_conflict_group_is_reported_without_splitting() -> None:
    allocation = assign_batches(_plan(), workers=3, max_functions=1)
    unassigned = {item["address"]: item["reason"] for item in allocation["unassigned"]}
    assert unassigned["00000400"] == "conflict_group_exceeds_max_functions"
    assert unassigned["00000500"] == "conflict_group_exceeds_max_functions"
    assigned = {target.address for values in allocation["workers"] for target in values}
    assert not {"00000400", "00000500"} & assigned


@pytest.mark.parametrize("workers,limit", [(0, 1), (1, 0), (True, 1)])
def test_invalid_assignment_limits_are_rejected(workers: int, limit: int) -> None:
    with pytest.raises(ValueError, match="positive integers"):
        assign_batches(_plan(), workers, limit)


def test_writer_hashes_parent_and_emits_loadable_worker_manifests(tmp_path: Path) -> None:
    manifest = tmp_path / "group.json"
    _plan().save(manifest)
    expected_sha = hashlib.sha256(manifest.read_bytes()).hexdigest()
    index = write_batch_assignments(manifest, tmp_path / "batches", workers=2, max_functions=3)
    assert index["parent_manifest_sha256"] == expected_sha
    assert index["assigned_count"] == 5
    assert index["unassigned_count"] == 0
    all_addresses = []
    all_non_function_keys: set[str] = set()
    for worker in index["workers"]:
        assert worker["manifest"] is not None
        child = TargetPlan.load(tmp_path / "batches" / worker["manifest"])
        all_addresses.extend(target.address for target in child.functions)
        keys = {key for key in worker["conflict_keys"] if not key.startswith("function:")}
        assert all_non_function_keys.isdisjoint(keys)
        all_non_function_keys.update(keys)
    assert sorted(all_addresses) == sorted(target.address for target in _plan().functions)
    assert json.loads((tmp_path / "batches" / "index.json").read_text()) == index


def test_assign_cli_is_reproducible_and_refuses_nonempty_output(tmp_path: Path) -> None:
    manifest = tmp_path / "group.json"
    _plan().save(manifest)
    args = ["assign", "--manifest", str(manifest), "--workers", "2", "--max-functions", "3"]
    assert main([*args, "--output", str(tmp_path / "a")]) == 0
    assert main([*args, "--output", str(tmp_path / "b")]) == 0
    assert (tmp_path / "a/index.json").read_bytes() == (tmp_path / "b/index.json").read_bytes()
    assert main([*args, "--output", str(tmp_path / "a")]) == 1
