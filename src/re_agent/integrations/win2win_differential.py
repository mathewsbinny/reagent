"""Import BFBC2 Win2Win function-differential evidence into a TargetPlan."""
from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

from re_agent.core.target_plan import TargetPlan
from re_agent.utils.address import checked_address

_SCHEMA = "bfbc2.worker-function-differential.v1"
_SHA256 = re.compile(r"[0-9a-f]{64}")
_HEX = re.compile(r"(?:0[xX])?[0-9a-fA-F]+")


@dataclass(frozen=True)
class Win2WinDifferentialImport:
    """A copied augmented plan and its bounded stock-conformance input."""

    plan: TargetPlan
    function_cases: dict[str, Any]
    selected_addresses: list[str]


def _sha256(value: object, label: str) -> str:
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise ValueError(f"{label} must be a lowercase SHA-256")
    return value


def _hex(value: object, label: str) -> str:
    if not isinstance(value, str) or _HEX.fullmatch(value.strip()) is None:
        raise ValueError(f"{label} must be a hexadecimal string")
    return value


def _validate_case(value: object, entry: str, seen: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"Differential case for {entry} must be an object")
    name = value.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError(f"Differential case for {entry} requires a name")
    if name in seen:
        raise ValueError(f"Duplicate differential case for {entry}: {name}")
    seen.add(name)
    registers = value.get("registers")
    if not isinstance(registers, dict) or any(
        not isinstance(register, str) or not register or not isinstance(raw, str) or _HEX.fullmatch(raw) is None
        for register, raw in registers.items()
    ):
        raise ValueError(f"Differential case {entry}/{name} has invalid registers")
    memory = value.get("memory")
    if not isinstance(memory, list):
        raise ValueError(f"Differential case {entry}/{name} requires a memory list")
    for item in memory:
        if not isinstance(item, dict):
            raise ValueError(f"Differential case {entry}/{name} has invalid memory")
        _hex(item.get("address"), f"Differential case {entry}/{name} memory address")
        data = item.get("hex")
        if not isinstance(data, str) or len(data) % 2 or re.fullmatch(r"[0-9a-fA-F]*", data) is None:
            raise ValueError(f"Differential case {entry}/{name} has invalid memory bytes")
    if "flags" in value:
        _hex(value["flags"], f"Differential case {entry}/{name} flags")
    status = value.get("status")
    if status not in {"pass", "fail"}:
        raise ValueError(f"Differential case {entry}/{name} requires pass/fail status")
    args = value.get("args", [])
    if not isinstance(args, list) or any(type(item) is not int and not isinstance(item, str) for item in args):
        raise ValueError(f"Differential case {entry}/{name} has invalid args")
    lift_seeds = value.get("lift_seeds", [])
    if not isinstance(lift_seeds, list):
        raise ValueError(f"Differential case {entry}/{name} lift_seeds must be a list")
    for seed in lift_seeds:
        checked_address(seed)
    if "compared_flags_mask" in value:
        _hex(value["compared_flags_mask"], f"Differential case {entry}/{name} flags mask")
    if "function_name" in value and not isinstance(value["function_name"], str):
        raise ValueError(f"Differential case {entry}/{name} function_name must be a string")
    return value


def validate_worker_report(report: object, target_sha256: str) -> list[dict[str, Any]]:
    """Validate and return normalized function records from the BFBC2 report."""
    expected = _sha256(target_sha256, "Target identity")
    if not isinstance(report, dict) or report.get("schema") != _SCHEMA:
        raise ValueError(f"Differential report must use schema {_SCHEMA}")
    if _sha256(report.get("game_sha256"), "Differential target identity") != expected:
        raise ValueError("Differential report target SHA-256 does not match the requested target")
    functions = report.get("functions")
    if not isinstance(functions, list) or not functions:
        raise ValueError("Differential report requires a nonempty functions list")
    normalized: list[dict[str, Any]] = []
    addresses: set[str] = set()
    for value in functions:
        if not isinstance(value, dict):
            raise ValueError("Differential function must be an object")
        address = checked_address(value.get("entry"))
        if address in addresses:
            raise ValueError(f"Duplicate differential function: {address}")
        addresses.add(address)
        _sha256(value.get("entry_instruction_sha256"), f"Differential entry {address} identity")
        count = value.get("entry_instruction_bytes_compared")
        if type(count) is not int or count < 1:
            raise ValueError(f"Differential entry {address} requires compared instruction bytes")
        source = value.get("emitted_source")
        if not isinstance(source, str) or not source.strip():
            raise ValueError(f"Differential entry {address} requires emitted_source")
        cases = value.get("cases")
        if not isinstance(cases, list) or not cases:
            raise ValueError(f"Differential entry {address} requires cases")
        seen_cases: set[str] = set()
        for case in cases:
            _validate_case(case, address, seen_cases)
        normalized.append({**value, "normalized_entry": address})
    return normalized


def _metric(record: dict[str, Any], name: str) -> object | None:
    metrics = record.get("metrics")
    context = record.get("context")
    win2win = context.get("win2win") if isinstance(context, dict) else None
    for source in (record, metrics if isinstance(metrics, dict) else {},
                   win2win if isinstance(win2win, dict) else {}):
        if name in source:
            return source[name]
    return None


def _formal_leaf(plan: TargetPlan, address: str, record: dict[str, Any]) -> bool:
    context = record.get("context")
    raw_gaps = context.get("gaps", []) if isinstance(context, dict) else []
    if any(gap.function == address and gap.kind == "unresolved_call" for gap in plan.gaps) or (
        isinstance(raw_gaps, list)
        and any(isinstance(gap, dict) and gap.get("kind") == "unresolved_call" for gap in raw_gaps)
    ):
        return False
    observations: list[int] = []
    for name in ("direct_calls", "callee_count", "callees"):
        value = _metric(record, name)
        if type(value) is int and value >= 0:
            observations.append(value)
        elif isinstance(value, list):
            observations.append(len(value))
    function = context.get("function") if isinstance(context, dict) else None
    if isinstance(function, dict):
        value = function.get("callees")
        if type(value) is int and value >= 0:
            observations.append(value)
        elif isinstance(value, list):
            observations.append(len(value))
    edge_count = sum(edge.get("source") == address for edge in plan.edges)
    if edge_count:
        observations.append(edge_count)
    return bool(observations) and all(count == 0 for count in observations)


def _trace_hits(record: dict[str, Any], function: dict[str, Any]) -> int:
    value = _metric(record, "trace_hits")
    if type(value) is int and value >= 0:
        return value
    evidence = function.get("startup_indirect_evidence", [])
    return len(evidence) if isinstance(evidence, list) else 0


def _function_name(function: dict[str, Any], fallback: str) -> str:
    value = function.get("name")
    if isinstance(value, str) and value.strip():
        return value
    names = sorted({case.get("function_name") for case in function["cases"]
                    if isinstance(case.get("function_name"), str) and case["function_name"]})
    return names[0] if len(names) == 1 else fallback


def _conformance_case(case: dict[str, Any]) -> dict[str, Any]:
    result = {
        key: copy.deepcopy(value)
        for key, value in case.items()
        if key not in {"status", "function_name", "compared_flags_mask"}
    }
    if "compared_flags_mask" in case:
        result["flag_mask"] = copy.deepcopy(case["compared_flags_mask"])
    return result


def _canonical_report_sha256(report: object) -> str:
    try:
        encoded = json.dumps(
            report, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        ).encode("ascii")
    except (TypeError, ValueError) as exc:
        raise ValueError("Differential report must be canonical JSON data") from exc
    return hashlib.sha256(encoded).hexdigest()


def _bind_entry_bytes(record: dict[str, Any], function: dict[str, Any], address: str) -> str:
    context = record.get("context")
    win2win = context.get("win2win") if isinstance(context, dict) else None
    raw = win2win.get("entry_bytes_hex") if isinstance(win2win, dict) else None
    if (not isinstance(raw, str) or len(raw) % 2
            or re.fullmatch(r"[0-9a-fA-F]*", raw) is None):
        raise ValueError(f"Differential entry {address} staged entry bytes are unavailable or invalid")
    count = function["entry_instruction_bytes_compared"]
    if len(raw) // 2 < count:
        raise ValueError(
            f"Differential entry {address} staged entry bytes are too short "
            f"({len(raw) // 2} available, {count} required)"
        )
    actual = hashlib.sha256(bytes.fromhex(raw[:count * 2])).hexdigest()
    if actual != function["entry_instruction_sha256"]:
        raise ValueError(f"Differential entry {address} instruction identity does not match staged entry bytes")
    return actual


def integrate_worker_differential(
    plan: TargetPlan,
    report: object,
    target_sha256: str,
    *,
    limit: int,
) -> Win2WinDifferentialImport:
    """Augment a copied plan and select the hottest passing formal leaves."""
    expected = _sha256(target_sha256, "Target identity")
    if plan.identity != expected:
        raise ValueError("TargetPlan identity does not match the differential target SHA-256")
    if type(limit) is not int or limit < 1:
        raise ValueError("Differential function limit must be a positive integer")
    functions = validate_worker_report(report, expected)
    report_sha256 = _canonical_report_sha256(report)
    augmented = copy.deepcopy(plan)
    targets = {target.address: target for target in augmented.functions}
    eligible: list[tuple[int, int, str, dict[str, Any]]] = []
    matched = 0
    for function in functions:
        address = function["normalized_entry"]
        if address not in targets:
            continue
        matched += 1
        record = augmented.evidence.setdefault(address, {})
        entry_sha256 = _bind_entry_bytes(record, function, address)
        cases = function["cases"]
        passed = sum(case["status"] == "pass" for case in cases)
        leaf = _formal_leaf(augmented, address, record)
        source = function["emitted_source"].strip().replace("\\", "/").lower()
        keys = record.get("conflict_keys", [])
        if not isinstance(keys, list):
            raise ValueError(f"TargetPlan conflict_keys for {address} must be a list")
        normalized_keys = {str(key).strip().lower() for key in keys if str(key).strip()}
        record["conflict_keys"] = sorted({*normalized_keys, f"source:{source}"})
        record["emitted_source"] = function["emitted_source"]
        record["differential"] = {
            "schema": _SCHEMA,
            "target_sha256": expected,
            "report_sha256": report_sha256,
            "entry_instruction_sha256": entry_sha256,
            "entry_instruction_bytes_compared": function["entry_instruction_bytes_compared"],
            "case_count": len(cases),
            "passed_cases": passed,
            "status": "pass" if passed == len(cases) else "fail",
            "formal_leaf": leaf,
            "emitted_source": function["emitted_source"],
        }
        if leaf and passed == len(cases):
            decomp = function.get("decomp_index")
            size = decomp.get("size") if isinstance(decomp, dict) else None
            size_rank = size if type(size) is int and size >= 0 else 1 << 60
            eligible.append((-_trace_hits(record, function), size_rank, address, function))
    if not matched:
        raise ValueError("Differential report has no functions in the TargetPlan")
    if not eligible:
        raise ValueError("Differential report has no passing formal leaf functions in the TargetPlan")
    selected = sorted(eligible)[:limit]
    output_functions = []
    for _, _, address, function in selected:
        target = targets[address]
        output_functions.append({
            "entry": f"0x{int(address, 16):x}",
            "name": _function_name(function, target.function_name or f"function_{address}"),
            "cases": [_conformance_case(case) for case in function["cases"]],
        })
    return Win2WinDifferentialImport(
        plan=augmented,
        function_cases={
            "provenance": {
                "schema": _SCHEMA,
                "target_sha256": expected,
                "report_sha256": report_sha256,
            },
            "functions": output_functions,
        },
        selected_addresses=[address for _, _, address, _ in selected],
    )
