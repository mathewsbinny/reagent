"""Import a Win2Win function inventory and export immutable evidence packets."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from re_agent.backend.win2win import Win2WinBackend
from re_agent.core.win2win_plan import build_win2win_inventory
from re_agent.integrations.win2win_differential import integrate_worker_differential
from re_agent.reports.evidence import export_evidence
from re_agent.utils.storage import atomic_json


def cmd_import_win2win(args: argparse.Namespace) -> int:
    if args.function_cases and not args.differential_report:
        raise ValueError("--function-cases requires --differential-report")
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
        export_evidence(plan, Path(args.evidence))
    print(
        f"Imported {len(plan.functions)} Win2Win functions, {len(plan.edges)} call edges, "
        f"and {len(plan.gaps)} explicit gaps. Manifest: {manifest}"
    )
    return 0
