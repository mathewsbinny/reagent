"""Deterministic, conflict-aware assignment of target manifests to workers."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from re_agent.core.models import FunctionTarget
from re_agent.core.target_plan import TargetPlan
from re_agent.utils.storage import atomic_json

_MISSING_SIZE = 1 << 60


def _nonnegative_int(value: object, default: int = 0) -> int:
    return value if type(value) is int and value >= 0 else default


def _first(record: dict[str, Any], names: tuple[str, ...]) -> object | None:
    metrics = record.get("metrics")
    context = record.get("context")
    win2win = context.get("win2win") if isinstance(context, dict) else None
    for source in (
        record,
        metrics if isinstance(metrics, dict) else {},
        win2win if isinstance(win2win, dict) else {},
    ):
        for name in names:
            if name in source:
                return source[name]
    return None


def _call_count(record: dict[str, Any]) -> int | None:
    context = record.get("context")
    raw_gaps = context.get("gaps", []) if isinstance(context, dict) else []
    if isinstance(raw_gaps, list) and any(
        isinstance(gap, dict) and gap.get("kind") == "unresolved_call" for gap in raw_gaps
    ):
        return None
    value = _first(record, ("direct_calls", "callee_count", "callees"))
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, list):
        return len(value)
    for container_name in ("decompile", "context"):
        container = record.get(container_name)
        if not isinstance(container, dict):
            continue
        function = container.get("function") if container_name == "context" else container
        if not isinstance(function, dict):
            continue
        value = function.get("callees")
        if type(value) is int and value >= 0:
            return value
        if isinstance(value, list):
            return len(value)
    return None


def _blocking_count(record: dict[str, Any]) -> int:
    forms = _first(record, ("blocking_forms", "unsupported_forms"))
    if isinstance(forms, (list, dict, set, tuple)):
        return len(forms)
    if type(forms) is int and forms >= 0:
        return forms
    status = str(_first(record, ("translation_status", "lift_status")) or "").lower()
    return 1 if status in {"blocked", "unsupported", "failed", "partial"} else 0


def _caller_count(target: FunctionTarget, record: dict[str, Any]) -> int:
    value = _first(record, ("callers", "caller_count"))
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, list):
        return len(value)
    context = record.get("context")
    function = context.get("function") if isinstance(context, dict) else None
    value = function.get("callers") if isinstance(function, dict) else None
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, list):
        return len(value)
    return target.caller_count


def rank_key(target: FunctionTarget, record: dict[str, Any]) -> tuple[int, int, int, int, int, str]:
    """Return the documented stable ranking tuple (lower sorts first)."""
    calls = _call_count(record)
    leaf_rank = 0 if calls == 0 else 1 if calls is None else 2
    trace_hits = _nonnegative_int(_first(record, ("trace_hits", "hit_count", "runtime_hits")))
    blockers = _blocking_count(record)
    size_value = _first(record, ("admitted_instructions", "instruction_count", "instruction_bytes"))
    size = _nonnegative_int(size_value, _MISSING_SIZE)
    callers = _caller_count(target, record)
    return (leaf_rank, -trace_hits, 0 if blockers else 1, size, -callers, target.address)


def conflict_keys(target: FunctionTarget, record: dict[str, Any]) -> list[str]:
    """Return normalized resources that must not be split across workers."""
    keys = {f"function:{target.address}"}
    supplied = _first(record, ("conflict_keys",)) or []
    if isinstance(supplied, list):
        keys.update(str(item).strip().lower() for item in supplied if str(item).strip())
    for name in ("emitted_source", "generated_source", "source_file", "code_page"):
        value = _first(record, (name,))
        if isinstance(value, str) and value.strip():
            keys.add("source:" + value.strip().replace("\\", "/").lower())
    return sorted(keys)


def _groups(plan: TargetPlan) -> list[list[FunctionTarget]]:
    by_address = {target.address: target for target in plan.functions}
    parent = {address: address for address in by_address}

    def find(address: str) -> str:
        while parent[address] != address:
            parent[address] = parent[parent[address]]
            address = parent[address]
        return address

    def union(left: str, right: str) -> None:
        left, right = find(left), find(right)
        if left != right:
            parent[max(left, right)] = min(left, right)

    owners: dict[str, str] = {}
    for target in plan.functions:
        for key in conflict_keys(target, plan.evidence.get(target.address, {})):
            if key == f"function:{target.address}":
                continue
            previous = owners.setdefault(key, target.address)
            union(previous, target.address)
    grouped: dict[str, list[FunctionTarget]] = {}
    for target in plan.functions:
        grouped.setdefault(find(target.address), []).append(target)
    for members in grouped.values():
        members.sort(key=lambda item: rank_key(item, plan.evidence.get(item.address, {})))
    return sorted(
        grouped.values(),
        key=lambda members: (rank_key(members[0], plan.evidence.get(members[0].address, {})),
                             tuple(item.address for item in members)),
    )


def assign_batches(plan: TargetPlan, workers: int, max_functions: int) -> dict[str, Any]:
    """Assign whole conflict groups to the least-loaded worker deterministically."""
    if type(workers) is not int or workers < 1 or type(max_functions) is not int or max_functions < 1:
        raise ValueError("Assignment workers and max-functions must be positive integers")
    assigned: list[list[FunctionTarget]] = [[] for _ in range(workers)]
    unassigned: list[dict[str, Any]] = []
    for group in _groups(plan):
        keys = sorted({key for target in group for key in conflict_keys(
            target, plan.evidence.get(target.address, {}))})
        choices = [index for index, values in enumerate(assigned)
                   if len(values) + len(group) <= max_functions]
        if not choices:
            reason = "conflict_group_exceeds_max_functions" if len(group) > max_functions else "worker_capacity"
            unassigned.extend({"address": target.address, "reason": reason, "conflict_keys": keys}
                              for target in group)
            continue
        worker = min(choices, key=lambda index: (len(assigned[index]), index))
        assigned[worker].extend(group)
    return {"workers": assigned, "unassigned": unassigned}


def _worker_plan(plan: TargetPlan, functions: list[FunctionTarget]) -> TargetPlan:
    addresses = {target.address for target in functions}
    seeds = [seed for seed in plan.seeds if seed in addresses]
    if not seeds:
        seeds = [target.address for target in functions]
    return TargetPlan(
        identity=plan.identity,
        seeds=seeds,
        functions=functions,
        edges=[dict(edge) for edge in plan.edges if edge["source"] in addresses],
        gaps=[gap for gap in plan.gaps if gap.function in addresses],
        evidence={address: plan.evidence[address] for address in sorted(addresses) if address in plan.evidence},
        max_depth=plan.max_depth,
        max_functions=max(len(functions), 1),
    )


def write_batch_assignments(manifest: Path, output: Path, workers: int, max_functions: int) -> dict[str, Any]:
    """Load a TargetPlan and write hash-bound worker manifests plus an index."""
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("Assignment output must be a new or empty directory")
    raw = manifest.read_bytes()
    parent_sha256 = hashlib.sha256(raw).hexdigest()
    plan = TargetPlan.load(manifest)
    allocation = assign_batches(plan, workers, max_functions)
    output.mkdir(parents=True, exist_ok=True)
    worker_records = []
    assigned_count = 0
    for number, functions in enumerate(allocation["workers"]):
        keys = sorted({key for target in functions for key in conflict_keys(
            target, plan.evidence.get(target.address, {}))})
        relative: str | None = None
        if functions:
            relative = f"worker-{number:03d}.json"
            _worker_plan(plan, functions).save(output / relative)
        assigned_count += len(functions)
        worker_records.append({
            "worker": number,
            "manifest": relative,
            "functions": [target.address for target in functions],
            "conflict_keys": keys,
        })
    index = {
        "schema": "re-agent.batch-assignment.v1",
        "schema_version": 1,
        "parent_manifest": manifest.name,
        "parent_manifest_sha256": parent_sha256,
        "identity": plan.identity,
        "rank_policy": ["direct-call-free", "trace-hits-desc", "blockers", "size", "callers-desc", "address"],
        "workers_requested": workers,
        "max_functions_per_worker": max_functions,
        "assigned_count": assigned_count,
        "unassigned_count": len(allocation["unassigned"]),
        "workers": worker_records,
        "unassigned": allocation["unassigned"],
    }
    atomic_json(output / "index.json", index)
    return index
