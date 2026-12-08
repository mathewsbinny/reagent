from __future__ import annotations

import json

import pytest

from re_agent.backend.protocol import BackendCapabilities
from re_agent.core.models import AnalysisArtifact, FunctionEntry
from re_agent.core.target_plan import TargetPlan
from re_agent.core.win2win_plan import build_win2win_inventory


class InventoryBackend:
    capabilities = BackendCapabilities(has_decompile=False, has_context=True, has_xrefs=True)

    def remaining(self, class_name: str | None = None) -> list[FunctionEntry]:
        return [FunctionEntry("0x401020", "Leaf", caller_count=2), FunctionEntry("0x401000", "Root")]

    def get_context(self, target: str) -> AnalysisArtifact:
        address = int(target, 16)
        callee = [{"addr": "0x401020", "name": "Leaf", "ref_type": "CALL"}] if address == 0x401000 else []
        payload = {
            "schema_version": 1,
            "kind": "function-context",
            "target": target,
            "function": {"address": target, "name": "Root", "callers": [], "callees": callee},
            "gaps": [],
            "win2win": {
                "image_sha256": "a" * 64,
                "trace_hits": 9 if address == 0x401020 else 1,
                "admitted_instructions": 3,
                "translation_status": "admitted",
                "blocking_forms": [],
            },
        }
        return AnalysisArtifact("function-context", target, json.dumps(payload))


def test_build_inventory_is_binary_bound_and_roundtrips(tmp_path) -> None:
    plan = build_win2win_inventory(InventoryBackend())
    assert plan.identity == "a" * 64
    assert [target.address for target in plan.functions] == ["00401000", "00401020"]
    assert plan.edges == [{"source": "00401000", "target": "00401020"}]
    assert plan.evidence["00401020"]["metrics"]["trace_hits"] == 9
    path = tmp_path / "manifest.json"
    plan.save(path)
    assert TargetPlan.load(path) == plan


def test_build_inventory_rejects_decompiler_claim() -> None:
    backend = InventoryBackend()
    backend.capabilities = BackendCapabilities(has_decompile=True, has_context=True)
    with pytest.raises(ValueError, match="must not claim"):
        build_win2win_inventory(backend)
