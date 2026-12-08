"""Import a Win2Win function inventory, diff snapshots, and export breakpoint sites."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from re_agent.backend.win2win import Win2WinBackend
from re_agent.core.target_plan import TargetPlan
from re_agent.core.win2win_plan import build_win2win_inventory
from re_agent.core.win2win_sites import diff_manifests, export_ranked_sites, load_batch_addresses
from re_agent.integrations.win2win_differential import integrate_worker_differential
from re_agent.reports.evidence import export_evidence
from re_agent.utils.storage import atomic_json


def cmd_import_win2win(args: argparse.Namespace) -> int:
    if args.function_cases and not args.differential_report:
        raise ValueError("--function-cases requires --differential-report")
    if getattr(args, "no_packets", False) and getattr(args, "packets_for_batch", None):
        raise ValueError("Choose either --no-packets or --packets-for-batch, not both")
    backend = Win2WinBackend(args.export_dir, args.address_map)
    plan = build_win2win_inventory(backend, limit=args.limit)
    if args.differential_report:
        report = json.loads(Path(args.differential_report).read_text(encoding="utf-8"))
        imported = integrate_worker_differential(
            plan, report, plan.identity, limit=args.differential_limit
        )
        plan = imported.plan
        if args.function_cases:
            atomic_json(Path(args.function_cases), imported.function_cases)
    manifest = Path(args.manifest)
    plan.save(manifest)
    if args.evidence:
        include_packets = not getattr(args, "no_packets", False)
        batch_path = getattr(args, "packets_for_batch", None)
        packet_addresses = load_batch_addresses(Path(batch_path)) if batch_path else None
        stats = export_evidence(
            plan,
            Path(args.evidence),
            include_packets=include_packets,
            packet_addresses=packet_addresses,
            update=getattr(args, "update_evidence", False),
        )
        print(
            f"Evidence export ({args.evidence}): written={stats['written']} "
            f"unchanged={stats['unchanged']} removed={stats['removed']}"
        )
    print(
        f"Imported {len(plan.functions)} Win2Win functions, {len(plan.edges)} call edges, "
        f"and {len(plan.gaps)} explicit gaps. Manifest: {manifest}"
    )
    return 0


def cmd_diff_win2win(args: argparse.Namespace) -> int:
    before = TargetPlan.load(Path(args.before))
    after = TargetPlan.load(Path(args.after))
    report = diff_manifests(before, after)
    if args.output:
        atomic_json(Path(args.output), report)
    s = report["summary"]
    print(
        f"Functions: {s['functions_before']} -> {s['functions_after']} "
        f"(+{s['functions_added']} / -{s['functions_removed']}); "
        f"Edges: {s['edges_before']} -> {s['edges_after']} (+{s['edges_added']}); "
        f"Unresolved calls: closed={s['unresolved_calls_closed']} opened={s['unresolved_calls_opened']}"
    )
    return 0


def cmd_export_sites(args: argparse.Namespace) -> int:
    plan = TargetPlan.load(Path(args.manifest))
    min_va = int(args.min_va, 0) if args.min_va else None
    max_va = int(args.max_va, 0) if args.max_va else None
    cfg_path = Path(args.cfg) if args.cfg else None
    site_plan = export_ranked_sites(
        plan,
        min_trace_hits=args.min_trace_hits,
        min_va=min_va,
        max_va=max_va,
        limit=args.limit,
        schema=args.schema,
        cfg_path=cfg_path,
    )
    atomic_json(Path(args.out), site_plan)
    print(f"Exported {site_plan['site_count']} ranked unresolved indirect-call sites to {args.out}")
    return 0
