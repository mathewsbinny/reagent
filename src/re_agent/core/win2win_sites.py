"""Ranked native breakpoint site-plan export and Win2Win manifest diffing."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from re_agent.core.target_plan import TargetPlan
from re_agent.utils.address import checked_address

try:
    import orjson as _orjson
except ImportError:  # pragma: no cover - optional fast path
    _orjson = None


def _load_json(path: Path) -> Any:
    if _orjson is not None:
        return _orjson.loads(path.read_bytes())
    return json.loads(path.read_text(encoding="utf-8"))


def load_batch_addresses(batch_path: Path) -> set[str]:
    """Extract normalized function addresses from a re-agent assign batch JSON."""
    payload = _load_json(batch_path)
    addresses: set[str] = set()
    if isinstance(payload, dict):
        if isinstance(payload.get("functions"), list):
            for item in payload["functions"]:
                if isinstance(item, str):
                    addresses.add(checked_address(item))
                elif isinstance(item, dict) and item.get("address"):
                    addresses.add(checked_address(item["address"]))
        for worker in payload.get("workers", []):
            if isinstance(worker, dict):
                for item in worker.get("functions", []):
                    if isinstance(item, str):
                        addresses.add(checked_address(item))
                    elif isinstance(item, dict) and item.get("address"):
                        addresses.add(checked_address(item["address"]))
    elif isinstance(payload, list):
        for item in payload:
            if isinstance(item, str):
                addresses.add(checked_address(item))
            elif isinstance(item, dict) and item.get("address"):
                addresses.add(checked_address(item["address"]))
    if not addresses:
        raise ValueError(f"No function addresses found in batch file: {batch_path}")
    return addresses


def diff_manifests(before: TargetPlan, after: TargetPlan) -> dict[str, Any]:
    """Compare two Win2Win ReAgent manifests for admitted functions and closed gaps."""
    if before.identity != after.identity:
        raise ValueError("Cannot diff manifests with different binary identities")

    before_fns = {f.address for f in before.functions}
    after_fns = {f.address for f in after.functions}
    added_fns = sorted(after_fns - before_fns)
    removed_fns = sorted(before_fns - after_fns)

    def _gap_key(gap: Any) -> tuple[str, str, str]:
        return (gap.function, gap.site or "", gap.kind)

    before_gaps = {_gap_key(g) for g in before.gaps}
    after_gaps = {_gap_key(g) for g in after.gaps}
    closed_gaps = sorted(before_gaps - after_gaps)
    opened_gaps = sorted(after_gaps - before_gaps)

    closed_unresolved_calls = [
        {"function": fn, "site": site, "kind": kind}
        for fn, site, kind in closed_gaps
        if kind == "unresolved_call"
    ]
    opened_unresolved_calls = [
        {"function": fn, "site": site, "kind": kind}
        for fn, site, kind in opened_gaps
        if kind == "unresolved_call"
    ]

    before_edges = {(e["source"], e["target"]) for e in before.edges}
    after_edges = {(e["source"], e["target"]) for e in after.edges}

    return {
        "schema": "reagent.win2win-diff.v1",
        "image_sha256": after.identity,
        "summary": {
            "functions_before": len(before_fns),
            "functions_after": len(after_fns),
            "functions_added": len(added_fns),
            "functions_removed": len(removed_fns),
            "edges_before": len(before_edges),
            "edges_after": len(after_edges),
            "edges_added": len(after_edges - before_edges),
            "gaps_before": len(before_gaps),
            "gaps_after": len(after_gaps),
            "gaps_closed": len(closed_gaps),
            "gaps_opened": len(opened_gaps),
            "unresolved_calls_closed": len(closed_unresolved_calls),
            "unresolved_calls_opened": len(opened_unresolved_calls),
        },
        "added_functions": added_fns,
        "removed_functions": removed_fns,
        "closed_unresolved_calls": closed_unresolved_calls,
        "opened_unresolved_calls": opened_unresolved_calls,
    }


def export_ranked_sites(
    plan: TargetPlan,
    *,
    min_trace_hits: int = 0,
    min_va: int | None = None,
    max_va: int | None = None,
    limit: int | None = None,
    schema: str = "win2win.native-breakpoints.v1",
    cfg_path: Path | None = None,
) -> dict[str, Any]:
    """Export ranked unresolved indirect-call sites from a ReAgent manifest."""
    if min_trace_hits < 0:
        raise ValueError("min_trace_hits must be nonnegative")
    if limit is not None and limit < 1:
        raise ValueError("limit must be a positive integer")
    if min_va is not None and max_va is not None and min_va > max_va:
        raise ValueError("min_va must not exceed max_va")

    insn_meta: dict[int, tuple[list[int], str]] = {}
    if cfg_path is not None:
        cfg = _load_json(cfg_path)
        for ins in cfg.get("instructions", []):
            addr = ins.get("address")
            if isinstance(addr, int):
                insn_meta[addr] = (ins.get("bytes", []), ins.get("text", ""))

    # Build enclosing-function metadata (trace_hits, conflict group)
    fn_metrics: dict[str, tuple[int, str]] = {}
    for target in plan.functions:
        rec = plan.evidence.get(target.address, {})
        metrics = rec.get("metrics", {}) if isinstance(rec, dict) else {}
        hits = int(metrics.get("trace_hits", 0) or 0) if isinstance(metrics, dict) else 0
        source = str(rec.get("generated_source", "")) if isinstance(rec, dict) else ""
        fn_metrics[target.address] = (hits, source)

    ranked: dict[int, dict[str, Any]] = {}
    for gap in plan.gaps:
        if gap.kind != "unresolved_call" or not gap.site:
            continue
        site_va = int(checked_address(gap.site), 16)
        if min_va is not None and site_va < min_va:
            continue
        if max_va is not None and site_va > max_va:
            continue
        hits, generated_source = fn_metrics.get(gap.function, (0, ""))
        if hits < min_trace_hits:
            continue
        existing = ranked.get(site_va)
        if existing is not None and existing["trace_hits"] >= hits:
            continue
        row: dict[str, Any] = {
            "va": site_va,
            "function": gap.function,
            "trace_hits": hits,
            "generated_source": generated_source,
            "reason": gap.reason,
        }
        if site_va in insn_meta:
            row["bytes"], row["text"] = insn_meta[site_va]
        ranked[site_va] = row

    ordered = sorted(ranked.values(), key=lambda item: (-item["trace_hits"], item["va"]))
    if limit is not None:
        ordered = ordered[:limit]

    return {
        "schema": schema,
        "image_sha256": plan.identity,
        "site_count": len(ordered),
        "filters": {
            "min_trace_hits": min_trace_hits,
            "min_va": f"0x{min_va:08x}" if min_va is not None else None,
            "max_va": f"0x{max_va:08x}" if max_va is not None else None,
            "limit": limit,
        },
        "sites": ordered,
    }
