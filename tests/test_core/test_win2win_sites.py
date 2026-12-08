"""Tests for Win2Win manifest diffing, ranked site export, and incremental evidence."""
from __future__ import annotations

import json
from pathlib import Path

from re_agent.backend.win2win import is_resolved_semantic_call
from re_agent.cli.main import main as cli_main
from re_agent.core.models import EvidenceGap, FunctionTarget
from re_agent.core.target_plan import TargetPlan
from re_agent.core.win2win_sites import diff_manifests, export_ranked_sites, load_batch_addresses
from re_agent.reports.evidence import export_evidence


def _sample_plan(sha: str = "a" * 64) -> TargetPlan:
    return TargetPlan(
        identity=sha,
        seeds=["0x00401000"],
        functions=[
            FunctionTarget("0x00401000", "Core", "init", 1),
            FunctionTarget("0x00950100", "Renderer", "draw", 2),
        ],
        edges=[{"source": "0x00401000", "target": "0x00950100"}],
        gaps=[
            EvidenceGap(
                function="0x00401000",
                reason="indirect call",
                origin="win2win",
                kind="unresolved_call",
                site="0x00401010",
            ),
            EvidenceGap(
                function="0x00950100",
                reason="indirect call",
                origin="win2win",
                kind="unresolved_call",
                site="0x00950120",
            ),
        ],
        evidence={
            "0x00401000": {
                "selection": "win2win-function-index",
                "generated_source": "code_page_1025.cpp",
                "metrics": {"trace_hits": 5},
            },
            "0x00950100": {
                "selection": "win2win-function-index",
                "generated_source": "code_page_2384.cpp",
                "metrics": {"trace_hits": 50},
            },
        },
        max_depth=1,
        max_functions=10,
    )


def test_forwarded_callback_static_is_resolved_semantic_call() -> None:
    assert is_resolved_semantic_call("forwarded_callback_static", 0x00401000)
    assert is_resolved_semantic_call("forwarded_member_callback_static", 0x00401000)
    assert not is_resolved_semantic_call("forwarded_callback_static", None)


def test_index_only_and_incremental_evidence_export(tmp_path: Path) -> None:
    plan = _sample_plan()
    idx_dir = tmp_path / "index_only"
    stats = export_evidence(plan, idx_dir, include_packets=False)
    assert stats == {"written": 0, "unchanged": 0, "removed": 0}
    assert not (idx_dir / "functions").exists()
    assert (idx_dir / "functions.tsv").is_file()
    assert (idx_dir / "gaps.tsv").is_file()

    inc_dir = tmp_path / "incremental"
    first = export_evidence(plan, inc_dir)
    assert first == {"written": 2, "unchanged": 0, "removed": 0}
    second = export_evidence(plan, inc_dir, update=True)
    assert second == {"written": 0, "unchanged": 2, "removed": 0}

    batch = tmp_path / "batch.json"
    batch.write_text(json.dumps({"workers": [{"functions": ["0x00950100"]}]}), encoding="utf-8")
    selected = load_batch_addresses(batch)
    assert selected == {"0x00950100"}
    batch_dir = tmp_path / "batch_packets"
    bstats = export_evidence(plan, batch_dir, packet_addresses=selected)
    assert bstats == {"written": 1, "unchanged": 0, "removed": 0}
    assert (batch_dir / "functions" / "0x00950100.json").is_file()
    assert not (batch_dir / "functions" / "0x00401000.json").exists()


def test_diff_manifests_and_export_sites_cli(tmp_path: Path) -> None:
    before = _sample_plan()
    after = _sample_plan()
    after.functions.append(FunctionTarget("0x00950200", "Renderer", "present", 1))
    after.edges.append({"source": "0x00950100", "target": "0x00950200"})
    after.gaps = [after.gaps[1]]
    after.evidence["0x00950200"] = {
        "selection": "win2win-function-index",
        "generated_source": "code_page_2384.cpp",
        "metrics": {"trace_hits": 10},
    }

    m1 = tmp_path / "before.json"
    m2 = tmp_path / "after.json"
    before.save(m1)
    after.save(m2)

    diff_path = tmp_path / "diff.json"
    assert cli_main(["diff-win2win", "--before", str(m1), "--after", str(m2), "--output", str(diff_path)]) == 0
    diff_data = json.loads(diff_path.read_text(encoding="utf-8"))
    assert diff_data["summary"]["functions_added"] == 1
    assert diff_data["summary"]["unresolved_calls_closed"] == 1
    assert diff_manifests(before, after)["added_functions"] == ["0x00950200"]

    sites_path = tmp_path / "sites.json"
    assert cli_main([
        "export-sites", "--manifest", str(m1), "--out", str(sites_path),
        "--min-va", "0x00950000", "--max-va", "0x009dffff",
    ]) == 0
    sites_data = json.loads(sites_path.read_text(encoding="utf-8"))
    assert [row["va"] for row in sites_data["sites"]] == [0x00950120]

    all_sites = export_ranked_sites(before)
    assert [row["va"] for row in all_sites["sites"]] == [0x00950120, 0x00401010]
