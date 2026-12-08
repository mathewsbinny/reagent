"""Export stored manifest evidence without backend queries or model calls."""
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from re_agent.core.target_plan import TargetPlan

try:
    import orjson as _orjson
except ImportError:  # pragma: no cover - optional fast path
    _orjson = None


def _dump_json(value: Any, *, indent: bool = True) -> bytes:
    if _orjson is not None:
        opts = _orjson.OPT_SORT_KEYS | (_orjson.OPT_INDENT_2 if indent else 0)
        return _orjson.dumps(value, option=opts) + b"\n"
    if indent:
        return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")
    return json.dumps(value, sort_keys=True, ensure_ascii=True).encode("utf-8")


def _tsv(value: object) -> str:
    return str(value).replace("\\", "\\\\").replace("\t", "\\t").replace("\r", "\\r").replace("\n", "\\n")


def _write_rows(path: Path, rows: list[list[object]]) -> None:
    path.write_text("".join("\t".join(_tsv(value) for value in row) + "\n" for row in rows), encoding="utf-8")


def export_evidence(
    plan: TargetPlan,
    output: Path,
    *,
    include_packets: bool = True,
    packet_addresses: set[str] | None = None,
    update: bool = False,
) -> dict[str, int]:
    """Export manifest evidence to TSV indexes and optional per-function JSON packets.

    By default, requires a new or empty destination so exports cannot overwrite
    unrelated files. Pass ``update=True`` to incrementally refresh an existing
    evidence directory (rewriting only changed function packets and pruning
    stale ones). Pass ``include_packets=False`` for fast index-only export, or
    ``packet_addresses`` to emit packets only for a selected worker batch.
    """
    if not update and output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("Evidence output must be a new or empty directory")
    if output.exists() and not output.is_dir():
        raise ValueError("Evidence output path is not a directory")
    output.mkdir(parents=True, exist_ok=True)
    packets = output / "functions"
    if include_packets:
        packets.mkdir(exist_ok=True)
    plan.save(output / "manifest.json")
    functions: list[list[object]] = [["address", "class", "function", "selection", "packet"]]
    calls: list[list[object]] = [["source", "target", "selected_target"]]
    references: list[list[object]] = [["function", "kind", "record_json", "origin"]]
    gaps: list[list[object]] = [["function", "site", "kind", "reason", "origin"]]
    index = ["# Stored function evidence", "", f"Input fingerprint: `{plan.identity}`", "",
             "Snapshot of returned evidence; missing or truncated records are not complete analysis.",
             "See [manifest](manifest.json), [functions](functions.tsv), [calls](calls.tsv),",
             "[references](references.tsv), and [gaps](gaps.tsv).", ""]

    gaps_by_function: dict[str, list[dict[str, Any]]] = {}
    for gap in plan.gaps:
        gaps_by_function.setdefault(gap.function, []).append(asdict(gap))

    addresses = {target.address for target in plan.functions}
    written = 0
    unchanged = 0
    removed = 0
    kept_packet_names: set[str] = set()

    for target in sorted(plan.functions, key=lambda item: item.address):
        record = plan.evidence.get(target.address, {})
        emit_packet = include_packets and (packet_addresses is None or target.address in packet_addresses)
        packet_path = ""
        if emit_packet:
            packet: dict[str, Any] = {
                "schema_version": 1, "identity": plan.identity, "function": asdict(target),
                "stored_evidence": record,
                "evidence_available": bool(record),
                "gaps": gaps_by_function.get(target.address, []),
            }
            raw_bytes = _dump_json(packet, indent=True)
            packet_name = f"{target.address}.json"
            kept_packet_names.add(packet_name)
            packet_path = f"functions/{packet_name}"
            target_file = packets / packet_name
            if update and target_file.is_file() and target_file.read_bytes() == raw_bytes:
                unchanged += 1
            else:
                target_file.write_bytes(raw_bytes)
                written += 1
            index.append(f"- [{target.address}]({packet_path})")
        else:
            index.append(f"- `{target.address}`")
        functions.append([target.address, target.class_name, target.function_name,
                          record.get("selection", ""), packet_path])
        context = record.get("context", {})
        if isinstance(context, dict):
            for kind in ("globals", "strings"):
                items = context.get(kind, [])
                if isinstance(items, list):
                    for item in items:
                        references.append([target.address, kind, json.dumps(item, sort_keys=True),
                                           context.get("origin", "unspecified")])

    if update and include_packets and packets.is_dir():
        for existing in packets.glob("*.json"):
            if existing.name not in kept_packet_names:
                existing.unlink()
                removed += 1

    for edge in sorted(plan.edges, key=lambda item: (item["source"], item["target"])):
        calls.append([edge["source"], edge["target"], edge["target"] in addresses])
    for gap in sorted(plan.gaps, key=lambda item: (
        item.function, item.site or "", item.kind, item.reason, item.origin
    )):
        gaps.append([gap.function, gap.site or "", gap.kind, gap.reason, gap.origin])
    for name, rows in (("functions", functions), ("calls", calls), ("references", references), ("gaps", gaps)):
        _write_rows(output / f"{name}.tsv", rows)
    (output / "INDEX.md").write_text("\n".join(index) + "\n", encoding="utf-8")
    return {"written": written, "unchanged": unchanged, "removed": removed}
