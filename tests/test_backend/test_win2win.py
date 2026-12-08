from __future__ import annotations

import json
from pathlib import Path

import pytest

from re_agent.backend.protocol import REBackend
from re_agent.backend.registry import create_backend
from re_agent.backend.win2win import Win2WinBackend, is_resolved_semantic_call
from re_agent.config.schema import BackendConfig
from re_agent.core.knowledge_graph import KnowledgeGraph
from re_agent.core.target_plan import build_plan
from re_agent.core.win2win_plan import build_win2win_inventory

BASE = 0x400000
FOO = 0x401000
BAR = 0x401020


def _write_bundle(path: Path, *, diagnostic: object | None = None, exhausted: bool = False) -> None:
    index = {
        "schema": "win2win.function-index.v1",
        "image_sha256": "a" * 64,
        "preferred_image_base": BASE,
        "image_size": 0x10000,
        "function_count": 2,
        "range_note": "next candidate boundary",
        "functions": [
            {
                "rva": 0x1000,
                "preferred_va": FOO,
                "sources": ["cfg", "trace"],
                "trace_hits": 7,
                "callers": [0x402000],
                "range_end": BAR,
                "admitted_instructions": 4,
                "translation_status": "admitted",
                "blocking_forms": [],
            },
            {
                "rva": 0x1020,
                "preferred_va": BAR,
                "sources": ["cfg"],
                "trace_hits": 0,
                "callers": [FOO, FOO],
                "range_end": 0x401030,
                "admitted_instructions": 2,
                "translation_status": "blocked",
                "blocking_forms": ["x86.fake"],
            },
        ],
    }
    cfg = {
        "schema": "win2win.cfg.v1",
        "guest_bits": 32,
        "entry": FOO,
        "budget_exhausted": exhausted,
        "image": {"image_base": BASE, "image_size": 0x10000},
        "blocks": [
            {"start": FOO, "end": 0x40100A, "instructions": [FOO, 0x401005]},
            {"start": 0x40100A, "end": BAR, "instructions": [0x40100A, 0x40100C]},
            {"start": BAR, "end": 0x401030, "instructions": [BAR, 0x401025]},
        ],
        "instructions": [
            {"address": FOO, "size": 5, "bytes": "e816000000", "text": "call 0x401020", "mnemonic": "call"},
            {"address": 0x401005, "size": 5, "bytes": "ff15000000", "text": "call [0]", "mnemonic": "call"},
            {"address": 0x40100A, "size": 2, "bytes": "7502", "text": "jnz 0x40100e", "mnemonic": "jnz"},
            {"address": 0x40100C, "size": 2, "bytes": "d8c0", "text": "fadd st(0)", "mnemonic": "fadd"},
            {"address": BAR, "size": 5, "bytes": "e800000000", "text": "call 0x401025", "mnemonic": "call"},
            {"address": 0x401025, "size": 1, "bytes": "c3", "text": "ret", "mnemonic": "ret"},
        ],
        "edges": [
            {"from": FOO, "to": BAR, "kind": "call_direct", "detail": ""},
            {"from": FOO, "to": 0x401005, "kind": "call_continuation", "detail": ""},
            {"from": 0x401005, "to": None, "kind": "call_import", "detail": "KERNEL32.dll!Sleep"},
            {"from": 0x401005, "to": 0x40100A, "kind": "fallthrough", "detail": ""},
            {"from": 0x40100A, "to": 0x40100C, "kind": "branch_not_taken", "detail": ""},
            {"from": 0x40100A, "to": None, "kind": "call_indirect_unknown", "detail": "register target"},
            {"from": BAR, "to": 0x401025, "kind": "call_direct", "detail": ""},
        ],
        "diagnostics": [] if diagnostic is None else [diagnostic],
    }
    (path / "function-index.json").write_text(json.dumps(index), encoding="utf-8")
    (path / "foo.cfg.json").write_text(json.dumps(cfg), encoding="utf-8")


def _backend(tmp_path: Path, **kwargs: object) -> Win2WinBackend:
    _write_bundle(tmp_path, **kwargs)
    return Win2WinBackend(str(tmp_path))


def test_capabilities_and_decompile_are_truthful(tmp_path: Path) -> None:
    backend = _backend(tmp_path)
    assert isinstance(backend, REBackend)
    assert not backend.capabilities.has_decompile
    assert backend.capabilities.has_asm
    assert backend.capabilities.has_cfg
    assert backend.capabilities.has_context
    with pytest.raises(NotImplementedError, match="not source-level"):
        backend.decompile("0x401000")


def test_preferred_va_only_and_registry_aliases(tmp_path: Path) -> None:
    _write_bundle(tmp_path)
    backend = create_backend(BackendConfig(type="win2win-json", export_dir=str(tmp_path)))
    assert backend.remaining()[0].address == "0x00401000"
    with pytest.raises(ValueError, match="RVAs are not accepted"):
        backend.xrefs_from("0x1000")
    with pytest.raises(ValueError, match="export_dir"):
        create_backend(BackendConfig(type="win2win"))


def test_xrefs_asm_cfg_and_context(tmp_path: Path) -> None:
    backend = _backend(tmp_path, diagnostic={"address": 0x40100A, "message": "partial"}, exhausted=True)
    assert [(ref.address, ref.name) for ref in backend.xrefs_from("401000")] == [
        ("0x00401020", "FUN_00401020")
    ]
    assert [ref.address for ref in backend.xrefs_to("0x401020")] == ["0x00401000"]

    asm = backend.get_asm("0x401000")
    assert asm and asm.instruction_count == 4 and asm.call_count == 2 and asm.has_fp_sensitive
    assert "KERNEL32" not in asm.instructions

    cfg_artifact = backend.get_cfg("0x401000")
    assert cfg_artifact is not None
    cfg = json.loads(cfg_artifact.content)["data"]
    assert [block["index"] for block in cfg] == [0, 1]
    assert cfg[0]["out"] == [1]

    context = json.loads(backend.get_context("0x401000").content)
    assert context["kind"] == "function-context"
    assert context["function"]["callees"][0]["addr"] == "0x00401020"
    assert context["win2win"]["imports"][0]["symbol"] == "KERNEL32.dll!Sleep"
    assert context["win2win"]["entry_bytes_hex"] == "e816000000ff150000007502d8c0"
    kinds = {gap["kind"] for gap in context["gaps"]}
    assert {"limit", "query_failed", "unresolved_call"} <= kinds
    bar_context = json.loads(backend.get_context("0x401020").content)
    assert not any(gap["kind"] == "query_failed" for gap in bar_context["gaps"])
    graph = KnowledgeGraph(tmp_path / "graph.json")
    graph.ingest_context(json.dumps(context))
    assert "function:00401020" in graph.nodes


def test_address_map_search_and_enumeration_do_not_confuse_admission_with_source_completion(tmp_path: Path) -> None:
    _write_bundle(tmp_path)
    names = tmp_path / "names.json"
    names.write_text(json.dumps({"401000": {"full_name": "Audio::Tick"}}), encoding="utf-8")
    backend = Win2WinBackend(str(tmp_path), str(names))
    match = backend.search("audio")
    assert [(item.class_name, item.name) for item in match] == [("Audio", "Tick")]
    assert [item.name for item in backend.remaining("Audio")] == ["Tick"]
    assert len(backend.unimplemented()) == 2
    assert any(item.address == "0x00401000" for item in backend.search("trace"))


def test_plan_follows_direct_calls_and_records_decompile_gap(tmp_path: Path) -> None:
    backend = _backend(tmp_path)
    plan = build_plan(backend, ["0x401000"], "a" * 64, max_depth=1)
    assert [target.address for target in plan.functions] == ["00401000", "00401020"]
    assert any(gap.origin == "decompile" and gap.kind == "query_failed" for gap in plan.gaps)
    assert plan.evidence["00401000"]["context"]["win2win"]["trace_hits"] == 7


@pytest.mark.parametrize("kind", [
    "call_direct", "call_readonly_pointer", "call_register_constant", "call_object_method",
    "factory_object_method_candidate", "thread_start_static", "forwarded_member_callback_static",
    "seh_handler_static", "cxx_catch_static",
])
def test_resolved_semantic_call_policy_accepts_guest_invocations(kind: str) -> None:
    assert is_resolved_semantic_call(kind, BAR)


@pytest.mark.parametrize("kind,target", [
    ("call_continuation", BAR), ("call_import", None), ("call_delay_import", BAR),
    ("call_indirect", None), ("jump_direct", BAR), ("cxx_continuation_static", BAR),
])
def test_resolved_semantic_call_policy_excludes_non_calls(kind: str, target: int | None) -> None:
    assert not is_resolved_semantic_call(kind, target)


def test_resolved_register_call_reaches_context_inventory_and_leaf_metrics(tmp_path: Path) -> None:
    _write_bundle(tmp_path)
    cfg_path = tmp_path / "foo.cfg.json"
    cfg = json.loads(cfg_path.read_text())
    cfg["edges"][0]["kind"] = "call_register_constant"
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    backend = Win2WinBackend(str(tmp_path))
    assert [item.address for item in backend.xrefs_from("0x401000")] == ["0x00401020"]
    plan = build_win2win_inventory(backend)
    assert plan.evidence["00401000"]["metrics"]["direct_calls"] == 1
    assert plan.edges == [{"source": "00401000", "target": "00401020"}]


def test_unaddressed_diagnostic_is_report_provenance_not_function_gap(tmp_path: Path) -> None:
    backend = _backend(tmp_path, diagnostic="global discovery note")
    foo = json.loads(backend.get_context("0x401000").content)
    bar = json.loads(backend.get_context("0x401020").content)
    assert not any(gap["kind"] == "query_failed" for gap in foo["gaps"] + bar["gaps"])
    assert foo["win2win"]["report_provenance"] == [{
        "path": str(tmp_path / "foo.cfg.json"), "diagnostics": ["global discovery note"]
    }]
    assert bar["win2win"]["report_provenance"] == []


def test_address_bearing_text_diagnostic_is_scoped_to_containing_function(tmp_path: Path) -> None:
    backend = _backend(tmp_path, diagnostic="decode failure: 0x00401020")
    foo = json.loads(backend.get_context("0x401000").content)
    bar = json.loads(backend.get_context("0x401020").content)
    assert not any(gap["kind"] == "query_failed" for gap in foo["gaps"])
    diagnostic = [gap for gap in bar["gaps"] if gap["kind"] == "query_failed"]
    assert len(diagnostic) == 1 and diagnostic[0]["site"] == "00401020"


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda index, cfg: index.update(schema="wrong"), "exactly one"),
        (lambda index, cfg: cfg["image"].update(image_size=1), "does not match"),
        (lambda index, cfg: index["functions"][0].update(preferred_va=0x501000), "Invalid Win2Win"),
        (lambda index, cfg: cfg["instructions"][0].update(address=BASE - 1), "Invalid Win2Win instruction"),
        (lambda index, cfg: cfg["instructions"][0].update(bytes="00"), "Invalid Win2Win instruction"),
        (lambda index, cfg: cfg["blocks"][0].update(end=FOO - 1), "Invalid Win2Win block"),
        (lambda index, cfg: cfg["edges"][0].update(to=BASE - 1), "Invalid Win2Win edge target"),
        (lambda index, cfg: cfg.update(entry=BASE - 1), "CFG entry"),
        (lambda index, cfg: cfg.update(diagnostics=[7]), "Invalid Win2Win CFG diagnostic"),
        (lambda index, cfg: cfg.update(diagnostics=[{"address": BASE - 1, "message": "bad"}]),
         "diagnostic address is outside"),
    ],
)
def test_malformed_or_mismatched_bundle_fails_closed(tmp_path: Path, mutate: object, message: str) -> None:
    _write_bundle(tmp_path)
    index_path, cfg_path = tmp_path / "function-index.json", tmp_path / "foo.cfg.json"
    index, cfg = json.loads(index_path.read_text()), json.loads(cfg_path.read_text())
    mutate(index, cfg)  # type: ignore[operator]
    index_path.write_text(json.dumps(index), encoding="utf-8")
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        Win2WinBackend(str(tmp_path))


def test_conflicting_cfg_records_are_rejected(tmp_path: Path) -> None:
    _write_bundle(tmp_path)
    cfg = json.loads((tmp_path / "foo.cfg.json").read_text())
    cfg["instructions"][0]["text"] = "different"
    (tmp_path / "conflict.cfg.json").write_text(json.dumps(cfg), encoding="utf-8")
    with pytest.raises(ValueError, match="Conflicting Win2Win instruction"):
        Win2WinBackend(str(tmp_path))


def test_repeated_lookups_use_prebuilt_function_indexes(tmp_path: Path) -> None:
    backend = _backend(tmp_path)

    class NoGlobalScanDict(dict):
        def __iter__(self):  # type: ignore[no-untyped-def]
            raise AssertionError("global dictionary scan")

        def items(self):  # type: ignore[no-untyped-def]
            raise AssertionError("global dictionary scan")

        def keys(self):  # type: ignore[no-untyped-def]
            raise AssertionError("global dictionary scan")

    class NoGlobalScanSet(set):
        def __iter__(self):  # type: ignore[no-untyped-def]
            raise AssertionError("global edge scan")

    backend._instructions = NoGlobalScanDict(backend._instructions)
    backend._blocks = NoGlobalScanDict(backend._blocks)
    backend._edges = NoGlobalScanSet(backend._edges)
    for _ in range(3):
        assert backend.get_asm("0x401000") is not None
        assert backend.xrefs_from("0x401000")[0].address == "0x00401020"
        assert backend.get_cfg("0x401000") is not None
        assert backend.get_context("0x401000").content
