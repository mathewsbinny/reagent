"""Synthetic tests for importing Win2Win BFBC2 differential evidence."""
from __future__ import annotations

import copy
import hashlib
import json

import pytest

from re_agent.core.models import FunctionTarget
from re_agent.core.target_plan import TargetPlan
from re_agent.integrations.win2win_differential import (
    integrate_worker_differential,
    validate_worker_report,
)

TARGET_SHA = "a" * 64


def _entry_bytes(entry: str) -> str:
    return int(entry, 0).to_bytes(4, "little").hex() + "90909090"


def _report_sha256(report: object) -> str:
    canonical = json.dumps(
        report, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")
    return hashlib.sha256(canonical).hexdigest()


def _case(name: str, status: str = "pass") -> dict[str, object]:
    return {
        "name": name,
        "registers": {"ecx": "0x7000500", "eax": "0x12345678"},
        "memory": [{"address": "0x7000500", "hex": "00000000"}],
        "flags": "0x202",
        "compared_flags_mask": "0xcd5",
        "function_name": f"fn_{name}",
        "status": status,
    }


def _function(entry: str, source: str, cases: list[dict[str, object]], size: int = 8) -> dict[str, object]:
    entry_bytes = bytes.fromhex(_entry_bytes(entry))
    return {
        "entry": entry,
        "decomp_index": {"index_file": "functions.jsonl", "line": 1, "size": size},
        "emitted_source": source,
        "entry_instruction_bytes_compared": 3,
        "entry_instruction_sha256": hashlib.sha256(entry_bytes[:3]).hexdigest(),
        "startup_indirect_evidence": [{"trace": 1}],
        "cases": cases,
    }


def _report() -> dict[str, object]:
    return {
        "schema": "bfbc2.worker-function-differential.v1",
        "game_sha256": TARGET_SHA,
        "functions": [
            _function("0x401000", "code_page_hot.cpp", [_case("hot")], 9),
            _function("0x402000", "code_page_cold.cpp", [_case("cold")], 2),
            _function("0x403000", "code_page_nonleaf.cpp", [_case("nonleaf")], 1),
        ],
    }


def _plan() -> TargetPlan:
    targets = [
        FunctionTarget("00401000", "", "Hot"),
        FunctionTarget("00402000", "", "Cold"),
        FunctionTarget("00403000", "", "Nonleaf"),
    ]
    evidence = {
        "00401000": {"context": {"function": {"callees": []}, "win2win": {
            "trace_hits": 30, "entry_bytes_hex": _entry_bytes("0x401000"),
        }}},
        "00402000": {"context": {"win2win": {"entry_bytes_hex": _entry_bytes("0x402000")}},
                       "metrics": {"trace_hits": 2, "direct_calls": 0}},
        "00403000": {"context": {"win2win": {"entry_bytes_hex": _entry_bytes("0x403000")}},
                       "metrics": {"trace_hits": 200, "direct_calls": 1}},
    }
    return TargetPlan(TARGET_SHA, [target.address for target in targets], targets, evidence=evidence)


def test_import_selects_hot_passing_leaf_and_augments_copy() -> None:
    original = _plan()
    report = _report()
    result = integrate_worker_differential(original, report, TARGET_SHA, limit=1)
    assert result.selected_addresses == ["00401000"]
    assert result.function_cases["functions"] == [{
        "entry": "0x401000",
        "name": "fn_hot",
        "cases": [{
            "name": "hot",
            "registers": {"ecx": "0x7000500", "eax": "0x12345678"},
            "memory": [{"address": "0x7000500", "hex": "00000000"}],
            "flags": "0x202",
            "flag_mask": "0xcd5",
        }],
    }]
    assert "compared_flags_mask" not in result.function_cases["functions"][0]["cases"][0]
    report_sha256 = _report_sha256(report)
    assert result.function_cases["provenance"] == {
        "schema": "bfbc2.worker-function-differential.v1",
        "target_sha256": TARGET_SHA,
        "report_sha256": report_sha256,
    }
    record = result.plan.evidence["00401000"]
    assert record["differential"]["formal_leaf"] is True
    assert record["differential"]["passed_cases"] == 1
    assert record["differential"]["report_sha256"] == report_sha256
    assert record["differential"]["entry_instruction_sha256"] == hashlib.sha256(
        bytes.fromhex(_entry_bytes("0x401000"))[:3]
    ).hexdigest()
    assert record["conflict_keys"] == ["source:code_page_hot.cpp"]
    assert result.plan.evidence["00403000"]["differential"]["formal_leaf"] is False
    assert "differential" not in original.evidence["00401000"]


def test_hotness_precedes_small_size_and_limit_is_deterministic() -> None:
    result = integrate_worker_differential(_plan(), _report(), TARGET_SHA, limit=2)
    assert result.selected_addresses == ["00401000", "00402000"]
    assert [item["entry"] for item in result.function_cases["functions"]] == ["0x401000", "0x402000"]


def test_failed_or_nonleaf_functions_are_not_eligible() -> None:
    report = _report()
    report["functions"][0]["cases"][0]["status"] = "fail"  # type: ignore[index]
    result = integrate_worker_differential(_plan(), report, TARGET_SHA, limit=3)
    assert result.selected_addresses == ["00402000"]
    assert result.plan.evidence["00401000"]["differential"]["status"] == "fail"


def test_target_and_plan_identities_are_enforced() -> None:
    with pytest.raises(ValueError, match="target SHA-256"):
        validate_worker_report(_report(), "b" * 64)
    plan = _plan()
    plan.identity = "b" * 64
    with pytest.raises(ValueError, match="TargetPlan identity"):
        integrate_worker_differential(plan, _report(), TARGET_SHA, limit=1)


def test_rejects_stale_or_too_short_staged_entry_bytes() -> None:
    report = _report()
    report["functions"][0]["entry_instruction_sha256"] = "b" * 64  # type: ignore[index]
    with pytest.raises(ValueError, match="does not match staged entry bytes"):
        integrate_worker_differential(_plan(), report, TARGET_SHA, limit=1)

    plan = _plan()
    plan.evidence["00401000"]["context"]["win2win"]["entry_bytes_hex"] = "90"  # type: ignore[index]
    with pytest.raises(ValueError, match="staged entry bytes are too short"):
        integrate_worker_differential(plan, _report(), TARGET_SHA, limit=1)


def test_requires_valid_staged_entry_bytes_for_every_matched_function() -> None:
    plan = _plan()
    del plan.evidence["00402000"]["context"]["win2win"]["entry_bytes_hex"]  # type: ignore[index]
    with pytest.raises(ValueError, match="00402000 staged entry bytes are unavailable"):
        integrate_worker_differential(plan, _report(), TARGET_SHA, limit=1)


@pytest.mark.parametrize("mutation,match", [
    (lambda report: report.update(schema="wrong"), "schema"),
    (lambda report: report["functions"][0].update(entry_instruction_sha256="bad"), "SHA-256"),
    (lambda report: report["functions"][0].update(entry_instruction_bytes_compared=0), "instruction bytes"),
    (lambda report: report["functions"][0]["cases"][0].update(memory="bad"), "memory list"),
    (lambda report: report["functions"].append(copy.deepcopy(report["functions"][0])), "Duplicate"),
])
def test_malformed_report_is_rejected(mutation, match: str) -> None:
    report = _report()
    mutation(report)
    with pytest.raises(ValueError, match=match):
        validate_worker_report(report, TARGET_SHA)


def test_requires_matching_passing_formal_leaf_and_positive_limit() -> None:
    plan = _plan()
    for address, record in plan.evidence.items():
        record["metrics"] = {"trace_hits": 1, "direct_calls": 1}
        record["context"] = {"win2win": {"entry_bytes_hex": _entry_bytes("0x" + address)}}
    with pytest.raises(ValueError, match="formal leaf"):
        integrate_worker_differential(plan, _report(), TARGET_SHA, limit=1)
    with pytest.raises(ValueError, match="positive integer"):
        integrate_worker_differential(_plan(), _report(), TARGET_SHA, limit=0)
