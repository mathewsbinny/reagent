"""Create deterministic, non-overlapping worker manifests."""
from __future__ import annotations

import argparse
from pathlib import Path

from re_agent.core.batch_assignment import write_batch_assignments


def cmd_assign(args: argparse.Namespace) -> int:
    index = write_batch_assignments(
        Path(args.manifest).resolve(), Path(args.output).resolve(), args.workers, args.max_functions
    )
    print(
        f"Assigned {index['assigned_count']} functions across {index['workers_requested']} workers; "
        f"{index['unassigned_count']} unassigned. Index: {Path(args.output).resolve() / 'index.json'}"
    )
    return 0
