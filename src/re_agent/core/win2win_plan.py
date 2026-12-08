"""Build a ReAgent inventory from a read-only Win2Win evidence backend."""
from __future__ import annotations

import json
from typing import Any

from re_agent.backend.protocol import REBackend
from re_agent.core.models import EvidenceGap, FunctionTarget
from re_agent.core.target_plan import TargetPlan
from re_agent.utils.address import checked_address


def _context(backend: REBackend, address: str) -> dict[str, Any]:
    method = getattr(backend, "get_context", None)
    if not callable(method):
        raise ValueError("Win2Win inventory export requires backend function context")
    artifact = method(address)
    if artifact is None:
        raise ValueError(f"Win2Win context is unavailable for {address}")
    value = json.loads(artifact.content)
    if not isinstance(value, dict) or value.get("kind") != "function-context":
        raise ValueError(f"Invalid Win2Win function context for {address}")
    if checked_address(value.get("target")) != checked_address(address):
        raise ValueError(f"Win2Win context target mismatch for {address}")
    return value


def build_win2win_inventory(backend: REBackend, *, limit: int | None = None) -> TargetPlan:
    """Return a deterministic, binary-bound manifest without decompiler/model calls."""
    if backend.capabilities.has_decompile:
        raise ValueError("Win2Win inventory backend must not claim decompiler support")
    entries = sorted(backend.remaining(), key=lambda item: checked_address(item.address))
    if limit is not None:
        if type(limit) is not int or limit < 1:
            raise ValueError("Win2Win inventory limit must be a positive integer")
        entries = entries[:limit]
    if not entries:
        raise ValueError("Win2Win inventory is empty")

    functions: list[FunctionTarget] = []
    evidence: dict[str, dict[str, Any]] = {}
    gaps: list[EvidenceGap] = []
    edges: set[tuple[str, str]] = set()
    identities: set[str] = set()

    for entry in entries:
        address = checked_address(entry.address)
        value = _context(backend, address)
        details = value.get("win2win")
        function = value.get("function")
        raw_gaps = value.get("gaps", [])
        if not isinstance(details, dict) or not isinstance(function, dict) or not isinstance(raw_gaps, list):
            raise ValueError(f"Incomplete Win2Win context for {address}")
        image_sha = details.get("image_sha256")
        if not isinstance(image_sha, str) or len(image_sha) != 64 or any(c not in "0123456789abcdef" for c in image_sha):
            raise ValueError(f"Invalid Win2Win image identity for {address}")
        identities.add(image_sha)
        callees = function.get("callees", [])
        callers = function.get("callers", [])
        if not isinstance(callees, list) or not isinstance(callers, list):
            raise ValueError(f"Invalid Win2Win call evidence for {address}")
        for callee in callees:
            if isinstance(callee, dict) and isinstance(callee.get("addr"), str):
                edges.add((address, checked_address(callee["addr"])))
        parsed_gaps = [EvidenceGap.from_dict(item) for item in raw_gaps]
        if any(item.function != address for item in parsed_gaps):
            raise ValueError(f"Win2Win evidence gap target mismatch for {address}")
        gaps.extend(parsed_gaps)
        functions.append(FunctionTarget(address, entry.class_name, entry.name, entry.caller_count))
        generated_source = f"code_page_{int(address, 16) >> 12}.cpp"
        evidence[address] = {
            "selection": "win2win-function-index",
            "generated_source": generated_source,
            "conflict_keys": [f"source:{generated_source}"],
            "context": value,
            "metrics": {
                "trace_hits": details.get("trace_hits", 0),
                "admitted_instructions": details.get("admitted_instructions", 0),
                "translation_status": details.get("translation_status", "unknown"),
                "blocking_forms": details.get("blocking_forms", []),
                "direct_calls": len(callees),
                "callers": len(callers),
            },
        }

    if len(identities) != 1:
        raise ValueError("Win2Win inventory mixes binary identities")
    selected = {target.address for target in functions}
    plan_edges = [
        {"source": source, "target": target}
        for source, target in sorted(edges)
        if source in selected
    ]
    return TargetPlan(
        identity=identities.pop(),
        seeds=[target.address for target in functions],
        functions=functions,
        edges=plan_edges,
        gaps=sorted(gaps, key=lambda item: (item.function, item.site or "", item.kind, item.origin, item.reason)),
        evidence=evidence,
        max_depth=0,
        max_functions=len(functions),
    )
