"""CLI entry point for re-agent."""

from __future__ import annotations

import argparse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="re-agent",
        description="Autonomous reverse engineering agent",
    )
    parser.add_argument("--version", action="version", version="%(prog)s 0.4.0")
    parser.add_argument("--config", default="re-agent.yaml", help="Config file path")

    sub = parser.add_subparsers(dest="command", help="Available commands")

    doctor_p = sub.add_parser("doctor", help="Check configuration and exported evidence without LLM calls")
    doctor_p.add_argument("--address", help="Check evidence for one function")
    benchmark_p = sub.add_parser("benchmark", help="Run a differential harness manifest")
    benchmark_p.add_argument("--manifest", required=True)
    benchmark_p.add_argument("--output")

    plan_p = sub.add_parser("plan", help="Export a bounded target manifest without LLM calls")
    plan_p.add_argument("--address", action="append", help="Seed function address (repeatable)")
    plan_p.add_argument("--match", action="append", help="Backend symbol search (repeatable)")
    plan_p.add_argument("--max-depth", type=int, default=1)
    plan_p.add_argument("--max-functions", type=int, default=100)
    plan_p.add_argument("--output", required=True)

    evidence_p = sub.add_parser("evidence", help="Export stored manifest evidence into searchable packets")
    evidence_p.add_argument("--manifest", required=True)
    evidence_p.add_argument("--output", required=True)

    win2win_p = sub.add_parser(
        "import-win2win", help="Import a Win2Win function index and export evidence packets"
    )
    win2win_p.add_argument("--export-dir", required=True, help="Flat Win2Win JSON evidence bundle")
    win2win_p.add_argument("--address-map", help="Optional preferred-VA symbol map")
    win2win_p.add_argument("--manifest", required=True, help="Output ReAgent target manifest")
    win2win_p.add_argument("--evidence", help="Evidence-packet directory (new/empty unless --update-evidence)")
    win2win_p.add_argument("--update-evidence", action="store_true", help="Incrementally refresh an existing evidence directory")
    win2win_p.add_argument("--no-packets", action="store_true", help="Skip per-function JSON packets (fast index-only export)")
    win2win_p.add_argument("--packets-for-batch", help="Emit per-function JSON packets only for functions in this assign batch JSON")
    win2win_p.add_argument("--limit", type=int, help="Optional deterministic inventory limit")
    win2win_p.add_argument("--differential-report", help="Validated BFBC2 worker differential report")
    win2win_p.add_argument("--differential-limit", type=int, default=5, help="Trace-hot leaf case limit")
    win2win_p.add_argument(
        "--function-cases", help="Output Win2Win conformance cases (requires --differential-report)"
    )

    diff_p = sub.add_parser("diff-win2win", help="Diff two Win2Win ReAgent manifests")
    diff_p.add_argument("--before", required=True, help="Older manifest.json")
    diff_p.add_argument("--after", required=True, help="Newer manifest.json")
    diff_p.add_argument("--output", help="Optional JSON diff report output path")

    sites_p = sub.add_parser("export-sites", help="Export ranked unresolved indirect-call sites from a manifest")
    sites_p.add_argument("--manifest", required=True, help="ReAgent target manifest.json")
    sites_p.add_argument("--out", required=True, help="Output native breakpoint site plan JSON")
    sites_p.add_argument("--cfg", help="Optional win2win.cfg.v1 JSON to attach instruction bytes and disassembly text")
    sites_p.add_argument("--min-trace-hits", type=int, default=0, help="Minimum enclosing-function trace hits")
    sites_p.add_argument("--min-va", help="Minimum site VA (hex or decimal, e.g. 0x00950000)")
    sites_p.add_argument("--max-va", help="Maximum site VA (hex or decimal, e.g. 0x009dffff)")
    sites_p.add_argument("--limit", type=int, help="Maximum number of ranked sites to export")
    sites_p.add_argument("--schema", default="win2win.native-breakpoints.v1", help="Output site-plan schema name")

    assign_p = sub.add_parser("assign", help="Split a target manifest into deterministic worker batches")
    assign_p.add_argument("--manifest", required=True)
    assign_p.add_argument("--workers", required=True, type=int)
    assign_p.add_argument("--max-functions", required=True, type=int)
    assign_p.add_argument("--output", required=True)

    # init
    init_p = sub.add_parser("init", help="Initialize re-agent.yaml config file")
    init_p.add_argument("--profile", default=None, help="Use a built-in project profile template")

    # reverse
    rev_p = sub.add_parser("reverse", help="Reverse engineer functions")
    rev_p.add_argument("--manifest", help="Target manifest produced by plan")
    rev_p.add_argument("--address", help="Single function address to reverse")
    rev_p.add_argument("--class", dest="class_name", help="Class name for class-level reversal")
    rev_p.add_argument("--max-functions", type=int, default=None, help="Max functions per class")
    rev_p.add_argument("--max-rounds", type=int, default=None, help="Max review rounds per function")
    rev_p.add_argument("--dry-run", action="store_true", help="Show plan without executing")
    rev_p.add_argument("--skip-parity", action="store_true", help="Skip parity check after PASS")

    # parity
    par_p = sub.add_parser("parity", help="Run parity checks on hooked functions")
    par_p.add_argument("--address", action="append", help="Specific address (repeatable)")
    par_p.add_argument("--filter", help="Regex filter on symbol/class")
    par_p.add_argument("--limit", type=int, help="Max functions to check")
    par_p.add_argument("--skip-ghidra", action="store_true", help="Source-only checks")
    par_p.add_argument("--strict-exit", action="store_true", help="Exit 1 on RED")
    par_p.add_argument("--output", help="Output JSON report path")

    # status
    stat_p = sub.add_parser("status", help="Show reversal progress")
    stat_p.add_argument("--manifest", help="Report coverage of a planned function group")
    stat_p.add_argument("--class", dest="class_name", help="Filter by class")
    stat_p.add_argument("--format", choices=["text", "json", "markdown"], default="text")

    # estimate
    estimate_p = sub.add_parser("estimate", help="Estimate token usage before a run")
    estimate_p.add_argument("--address", help="Single function address")
    estimate_p.add_argument("--class", dest="class_name", help="Class name to estimate")
    estimate_p.add_argument("--limit", type=int, default=50, help="Maximum functions to inspect")

    return parser


def _main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    if args.command == "evidence":
        from re_agent.cli.cmd_evidence import cmd_evidence

        return cmd_evidence(args)
    if args.command == "assign":
        from re_agent.cli.cmd_assign import cmd_assign

        return cmd_assign(args)
    if args.command == "plan":
        from re_agent.cli.cmd_plan import cmd_plan

        return cmd_plan(args)
    if args.command == "import-win2win":
        from re_agent.cli.cmd_import_win2win import cmd_import_win2win

        return cmd_import_win2win(args)
    if args.command == "diff-win2win":
        from re_agent.cli.cmd_import_win2win import cmd_diff_win2win

        return cmd_diff_win2win(args)
    if args.command == "export-sites":
        from re_agent.cli.cmd_import_win2win import cmd_export_sites

        return cmd_export_sites(args)
    if args.command == "doctor":
        from re_agent.cli.cmd_doctor import cmd_doctor

        return cmd_doctor(args)
    if args.command == "benchmark":
        from re_agent.cli.cmd_benchmark import cmd_benchmark

        return cmd_benchmark(args)

    if args.command == "init":
        from re_agent.cli.cmd_init import cmd_init

        return cmd_init(args)

    if args.command == "reverse":
        from re_agent.cli.cmd_reverse import cmd_reverse

        return cmd_reverse(args)

    if args.command == "parity":
        from re_agent.cli.cmd_parity import cmd_parity

        return cmd_parity(args)

    if args.command == "status":
        from re_agent.cli.cmd_status import cmd_status

        return cmd_status(args)

    if args.command == "estimate":
        from re_agent.cli.cmd_estimate import cmd_estimate

        return cmd_estimate(args)

    parser.print_help()
    return 1


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except (ValueError, RuntimeError, OSError) as exc:
        import sys

        print(f"Error: {exc}", file=sys.stderr)
        return 1
