"""Typed reader for staged Win2Win function-index and CFG artifacts."""

from __future__ import annotations

import json
import re
from bisect import bisect_left, bisect_right
from dataclasses import asdict
from itertools import chain
from pathlib import Path
from typing import Any

try:
    import orjson as _orjson
except ImportError:  # pragma: no cover - optional fast path
    _orjson = None


def _load_json_file(path: Path) -> Any:
    if _orjson is not None:
        return _orjson.loads(path.read_bytes())
    return json.loads(path.read_text(encoding="utf-8"))

from re_agent.backend.protocol import BackendCapabilities
from re_agent.core.models import (
    AnalysisArtifact,
    AsmResult,
    DecompileResult,
    EnumDef,
    EvidenceGap,
    FunctionEntry,
    StructDef,
    XRef,
)
from re_agent.utils.address import checked_address, normalize_address
from re_agent.utils.text import has_fp_asm

_U32_LIMIT = 1 << 32
_DIAGNOSTIC_ADDRESS = re.compile(r"\b0[xX]([0-9a-fA-F]+)\b")

# Resolved guest-to-guest invocation edges. Continuations, imports, unresolved
# transfers, and ordinary control-flow edges are deliberately absent.
RESOLVED_SEMANTIC_CALL_KINDS = frozenset({
    "call_direct",
    "call_readonly_pointer",
    "call_register_constant",
    "call_object_method",
    "factory_object_method_candidate",
    "object_method_after_call_candidate",
    "object_dispatch_candidate",
    "thread_start_static",
    "user_apc_static",
    "wave_callback_static",
    "winsock_completion_static",
    "winhttp_status_static",
    "crt_invalid_parameter_static",
    "crt_sort_static",
    "crt_purecall_static",
    "crt_signal_static",
    "dbghelp_enum_static",
    "directsound_enum_static",
    "crt_initializer_static",
    "forwarded_callback_static",
    "forwarded_member_callback_static",
    "seh_filter_static",
    "seh_handler_static",
    "seh_finally_static",
    "seh_registration_static",
    "seh_cookie_static",
    "cxx_catch_static",
    "cxx_unwind_static",
    "cxx_registration_static",
})


def is_resolved_semantic_call(kind: str, target: int | None) -> bool:
    """Return whether an edge is a resolved guest invocation dependency."""
    return target is not None and kind in RESOLVED_SEMANTIC_CALL_KINDS


class Win2WinBackend:
    """Read a flat directory of Win2Win JSON evidence.

    The bundle must contain exactly one ``win2win.function-index.v1`` object
    and may contain any number of ``win2win.cfg.v1`` reports. Addresses exposed
    by this backend are preferred-image virtual addresses, never RVAs.
    """

    def __init__(self, export_dir: str, address_map: str | None = None) -> None:
        self.root = Path(export_dir).resolve()
        if not self.root.is_dir():
            raise ValueError(f"Win2Win export directory not found: {self.root}")

        objects: list[tuple[Path, dict[str, Any]]] = []
        for path in sorted(self.root.glob("*.json")):
            value = _load_json_file(path)
            if not isinstance(value, dict):
                raise ValueError(f"Win2Win bundle object must be a JSON mapping: {path}")
            objects.append((path, value))

        indexes = [(path, value) for path, value in objects if value.get("schema") == "win2win.function-index.v1"]
        if len(indexes) != 1:
            raise ValueError(
                "Win2Win bundle requires exactly one win2win.function-index.v1 object "
                f"(found {len(indexes)})"
            )
        self._index_path, self._index = indexes[0]
        self._base = self._require_int(self._index, "preferred_image_base", self._index_path)
        self._image_size = self._require_int(self._index, "image_size", self._index_path)
        if (self._base < 0 or self._base >= _U32_LIMIT or self._image_size <= 0
                or self._base + self._image_size > _U32_LIMIT):
            raise ValueError("Win2Win function index has an invalid preferred image range")

        rows = self._index.get("functions")
        if not isinstance(rows, list):
            raise ValueError("Win2Win function index functions must be a list")
        self._functions: dict[int, dict[str, Any]] = {}
        for row in rows:
            self._add_function(row)
        declared_count = self._index.get("function_count")
        if type(declared_count) is not int or declared_count != len(self._functions):
            raise ValueError("Win2Win function index function_count does not match functions")
        self._function_starts = sorted(self._functions)
        previous_end = self._base
        for start in self._function_starts:
            if start < previous_end:
                raise ValueError(f"Overlapping Win2Win function ranges at 0x{start:x}")
            previous_end = self._functions[start]["range_end"]

        self._names = self._load_names(Path(address_map).resolve()) if address_map else {}
        self._instructions: dict[int, dict[str, Any]] = {}
        self._blocks: dict[int, dict[str, Any]] = {}
        self._edges: set[tuple[int, int | None, str, str]] = set()
        self._reports: list[dict[str, Any]] = []
        for path, value in objects:
            if value.get("schema") == "win2win.cfg.v1":
                self._add_cfg(path, value)
        self._build_lookup_indexes()

        self._caps = BackendCapabilities(
            has_decompile=False,
            has_asm=bool(self._instructions),
            has_structs=False,
            has_xrefs=True,
            has_search=True,
            has_enums=False,
            has_context=True,
            has_vtables=False,
            has_globals=False,
            has_strings=False,
            has_pcode=False,
            has_cfg=bool(self._blocks),
        )

    def _build_lookup_indexes(self) -> None:
        """Build bounded per-function views once for large whole-program bundles."""
        self._instruction_addresses = sorted(self._instructions)
        previous_end = self._base
        for address in self._instruction_addresses:
            if address < previous_end:
                raise ValueError(f"Overlapping Win2Win instructions at 0x{address:x}")
            previous_end = address + self._instructions[address]["size"]
        self._block_addresses = sorted(self._blocks)
        previous_end = self._base
        for address in self._block_addresses:
            if address < previous_end:
                raise ValueError(f"Overlapping Win2Win blocks at 0x{address:x}")
            previous_end = self._blocks[address]["end"]
        self._edges_by_function: dict[int, list[tuple[int, int | None, str, str]]] = {}
        for edge in sorted(self._edges, key=self._edge_sort_key):
            function = self._containing_function(edge[0])
            if function is not None:
                self._edges_by_function.setdefault(function, []).append(edge)
        self._edges.clear()
        self._reports_by_function: dict[int, list[dict[str, Any]]] = {}
        self._diagnostics_by_function: dict[int, list[tuple[str, str, int]]] = {}
        self._report_provenance_by_function: dict[int, list[dict[str, Any]]] = {}
        for report in self._reports:
            functions = {
                function
                for item in chain((report["entry"],), report.pop("addresses"))
                if (function := self._containing_function(item)) is not None
            }
            report["functions"] = functions
            for function in functions:
                self._reports_by_function.setdefault(function, []).append(report)
            unaddressed = []
            for diagnostic, addresses in report.pop("diagnostics"):
                associated = False
                text = diagnostic["message"] if isinstance(diagnostic, dict) else diagnostic
                for site in addresses:
                    function = self._containing_function(site)
                    if function is not None:
                        self._diagnostics_by_function.setdefault(function, []).append(
                            (report["path"], text, site)
                        )
                        associated = True
                if not associated:
                    unaddressed.append(diagnostic)
            entry_function = self._containing_function(report["entry"])
            if unaddressed and entry_function is not None:
                self._report_provenance_by_function.setdefault(entry_function, []).append({
                    "path": report["path"],
                    "diagnostics": unaddressed,
                })

    def _containing_function(self, address: int) -> int | None:
        index = bisect_right(self._function_starts, address) - 1
        if index < 0:
            return None
        start = self._function_starts[index]
        return start if address < self._functions[start]["range_end"] else None

    def _in_image(self, address: int, size: int = 1) -> bool:
        return (type(address) is int and type(size) is int and size > 0
                and self._base <= address < self._base + self._image_size
                and address + size <= self._base + self._image_size)

    @property
    def capabilities(self) -> BackendCapabilities:
        return self._caps

    @staticmethod
    def _require_int(value: dict[str, Any], key: str, origin: Path) -> int:
        result = value.get(key)
        if type(result) is not int:
            raise ValueError(f"Win2Win {key} must be an integer in {origin}")
        return result

    def _add_function(self, value: object) -> None:
        if not isinstance(value, dict):
            raise ValueError("Win2Win function index row must be an object")
        va = self._require_int(value, "preferred_va", self._index_path)
        rva = self._require_int(value, "rva", self._index_path)
        end = self._require_int(value, "range_end", self._index_path)
        if va != self._base + rva or not (self._base <= va < end <= self._base + self._image_size):
            raise ValueError(f"Invalid Win2Win preferred-VA range at 0x{va:x}")
        callers = value.get("callers")
        sources = value.get("sources")
        blocking = value.get("blocking_forms")
        if not isinstance(callers, list) or any(type(item) is not int for item in callers):
            raise ValueError(f"Invalid Win2Win callers at 0x{va:x}")
        if not isinstance(sources, list) or any(not isinstance(item, str) for item in sources):
            raise ValueError(f"Invalid Win2Win sources at 0x{va:x}")
        if not isinstance(blocking, list):
            raise ValueError(f"Invalid Win2Win blocking_forms at 0x{va:x}")
        if va in self._functions:
            raise ValueError(f"Duplicate Win2Win function preferred VA: 0x{va:x}")
        self._functions[va] = value

    def _load_names(self, path: Path) -> dict[int, str]:
        value = _load_json_file(path)
        if not isinstance(value, dict):
            raise ValueError(f"Win2Win address map must be a JSON mapping: {path}")
        names: dict[int, str] = {}
        for raw_address, raw_entry in value.items():
            try:
                address = int(checked_address(raw_address), 16)
            except ValueError as exc:
                raise ValueError(f"Invalid preferred VA in Win2Win address map: {raw_address!r}") from exc
            if isinstance(raw_entry, dict):
                name = raw_entry.get("full_name") or raw_entry.get("name")
            else:
                name = raw_entry
            if name is not None and (not isinstance(name, str) or not name.strip()):
                raise ValueError(f"Invalid Win2Win name for 0x{address:x}")
            if isinstance(name, str):
                names[address] = name.strip()
        return names

    def _add_cfg(self, path: Path, value: dict[str, Any]) -> None:
        if value.get("guest_bits") != 32:
            raise ValueError(f"Win2Win backend requires a 32-bit guest CFG: {path}")
        image = value.get("image")
        if not isinstance(image, dict):
            raise ValueError(f"Win2Win CFG image must be an object: {path}")
        if image.get("image_base") != self._base or image.get("image_size") != self._image_size:
            raise ValueError(f"Win2Win CFG image range does not match function index: {path}")
        instructions = value.get("instructions")
        blocks = value.get("blocks")
        edges = value.get("edges")
        diagnostics = value.get("diagnostics")
        if not isinstance(instructions, list) or not isinstance(blocks, list) or not isinstance(edges, list):
            raise ValueError(f"Win2Win CFG instructions, blocks, and edges must be lists: {path}")
        if not isinstance(diagnostics, list):
            raise ValueError(f"Win2Win CFG diagnostics must be a list: {path}")

        covered: list[int] = []
        local_instructions: dict[int, dict[str, Any]] = {}
        for instruction in instructions:
            if not isinstance(instruction, dict):
                raise ValueError(f"Invalid Win2Win instruction in {path}")
            address, size, raw_bytes = instruction.get("address"), instruction.get("size"), instruction.get("bytes")
            if (type(address) is not int or type(size) is not int or not self._in_image(address, size)
                    or not isinstance(raw_bytes, str) or len(raw_bytes) != size * 2
                    or re.fullmatch(r"[0-9a-fA-F]+", raw_bytes) is None):
                raise ValueError(f"Invalid Win2Win instruction in {path}")
            if address in local_instructions:
                raise ValueError(f"Duplicate Win2Win instruction at 0x{address:x}: {path}")
            local_instructions[address] = instruction
            self._merge_record(self._instructions, address, instruction, "instruction", path)
            covered.append(address)
        previous_end = self._base
        for address in sorted(local_instructions):
            if address < previous_end:
                raise ValueError(f"Overlapping Win2Win instructions at 0x{address:x}: {path}")
            previous_end = address + local_instructions[address]["size"]

        local_blocks: list[dict[str, Any]] = []
        for block in blocks:
            if not isinstance(block, dict):
                raise ValueError(f"Invalid Win2Win block in {path}")
            start, end, members = block.get("start"), block.get("end"), block.get("instructions")
            if (type(start) is not int or type(end) is not int or not self._in_image(start, end - start)
                    or not isinstance(members, list) or not members
                    or any(type(item) is not int or item not in local_instructions
                           or not (start <= item < end)
                           or item + local_instructions[item]["size"] > end for item in members)
                    or members != sorted(set(members)) or start not in members):
                raise ValueError(f"Invalid Win2Win block in {path}")
            local_blocks.append(block)
            self._merge_record(self._blocks, start, block, "block", path)
        previous_end = self._base
        for block in sorted(local_blocks, key=lambda item: item["start"]):
            if block["start"] < previous_end:
                raise ValueError(f"Overlapping Win2Win blocks at 0x{block['start']:x}: {path}")
            previous_end = block["end"]
        for edge in edges:
            if not isinstance(edge, dict) or type(edge.get("from")) is not int:
                raise ValueError(f"Invalid Win2Win edge in {path}")
            source, target = edge["from"], edge.get("to")
            kind, detail = edge.get("kind"), edge.get("detail", "")
            if source not in local_instructions or (target is not None and not self._in_image(target)):
                raise ValueError(f"Invalid Win2Win edge target in {path}")
            if not isinstance(kind, str) or not isinstance(detail, str):
                raise ValueError(f"Invalid Win2Win edge metadata in {path}")
            self._edges.add((source, target, kind, detail))
        entry = value.get("entry")
        if type(entry) is not int or not self._in_image(entry):
            raise ValueError(f"Win2Win CFG entry must be an integer: {path}")
        parsed_diagnostics = [self._diagnostic(item, path) for item in diagnostics]
        self._reports.append(
            {
                "path": str(path),
                "entry": entry,
                "addresses": covered,
                "budget_exhausted": value.get("budget_exhausted") is True,
                "diagnostics": parsed_diagnostics,
            }
        )

    def _diagnostic(self, value: object, path: Path) -> tuple[str | dict[str, Any], list[int]]:
        if isinstance(value, str):
            if not value.strip():
                raise ValueError(f"Invalid Win2Win CFG diagnostic in {path}")
            addresses = [int(match.group(1), 16) for match in _DIAGNOSTIC_ADDRESS.finditer(value)]
            if any(not self._in_image(address) for address in addresses):
                raise ValueError(f"Win2Win CFG diagnostic address is outside the image: {path}")
            return value, addresses
        if isinstance(value, dict):
            message, address = value.get("message"), value.get("address")
            if not isinstance(message, str) or not message.strip():
                raise ValueError(f"Invalid Win2Win CFG diagnostic in {path}")
            if address is None:
                return value, []
            if type(address) is not int or not self._in_image(address):
                raise ValueError(f"Win2Win CFG diagnostic address is outside the image: {path}")
            return value, [address]
        raise ValueError(f"Invalid Win2Win CFG diagnostic in {path}")

    @staticmethod
    def _merge_record(
        records: dict[int, dict[str, Any]], address: int, value: dict[str, Any], kind: str, path: Path
    ) -> None:
        previous = records.get(address)
        if previous is not None and previous != value:
            raise ValueError(f"Conflicting Win2Win {kind} at 0x{address:x}: {path}")
        records[address] = value

    def _resolve(self, target: str) -> tuple[int, dict[str, Any]]:
        try:
            address = int(checked_address(target), 16)
        except ValueError as exc:
            raise ValueError("Win2Win targets must be hexadecimal preferred virtual addresses") from exc
        row = self._functions.get(address)
        if row is None:
            raise ValueError(f"Win2Win function not found at preferred VA 0x{address:x}; RVAs are not accepted")
        return address, row

    @staticmethod
    def _address(address: int) -> str:
        return f"0x{address:08x}"

    @staticmethod
    def _edge_sort_key(edge: tuple[int, int | None, str, str]) -> tuple[int, int, str, str]:
        source, target, kind, detail = edge
        return source, -1 if target is None else target, kind, detail

    def _name(self, address: int) -> str:
        return self._names.get(address, f"FUN_{address:08X}")

    def _entry(self, address: int, row: dict[str, Any]) -> FunctionEntry:
        full_name = self._name(address)
        class_name, separator, name = full_name.rpartition("::")
        return FunctionEntry(
            address=self._address(address),
            name=name if separator else full_name,
            class_name=class_name if separator else "",
            caller_count=len(set(row["callers"])),
        )

    def decompile(self, target: str) -> DecompileResult:
        self._resolve(target)
        raise NotImplementedError(
            "Win2Win artifacts provide lifted machine-code and CFG evidence, not source-level decompiler pseudocode"
        )

    def xrefs_to(self, target: str) -> list[XRef]:
        _address, row = self._resolve(target)
        return [
            XRef(self._address(caller), self._name(caller), "CALL")
            for caller in sorted(set(row["callers"]))
        ]

    def xrefs_from(self, target: str) -> list[XRef]:
        address, _row = self._resolve(target)
        callees = {
            edge_target
            for _source, edge_target, kind, _detail in self._function_edges(address)
            if is_resolved_semantic_call(kind, edge_target) and edge_target in self._functions
        }
        return [XRef(self._address(callee), self._name(callee), "CALL") for callee in sorted(callees)]

    def get_struct(self, name: str) -> StructDef | None:
        return None

    def get_enum(self, name: str) -> EnumDef | None:
        return None

    def get_asm(self, target: str) -> AsmResult | None:
        address, row = self._resolve(target)
        instructions = self._function_instructions(row)
        if not instructions:
            return None
        lines = []
        for instruction in instructions:
            raw_bytes = str(instruction.get("bytes", ""))
            text = str(instruction.get("text", instruction.get("mnemonic", "")))
            lines.append(f"{self._address(instruction['address'])}  {raw_bytes:<20} {text}".rstrip())
        listing = "\n".join(lines)
        call_count = sum(str(item.get("mnemonic", "")).lower().startswith("call") for item in instructions)
        normalized_ops = "\n".join(
            f"{item['address']:08X} {str(item.get('mnemonic', '')).upper()}" for item in instructions
        )
        return AsmResult(address=self._address(address), instructions=listing, instruction_count=len(lines),
                         call_count=call_count, has_fp_sensitive=has_fp_asm(normalized_ops))

    def _function_instructions(self, row: dict[str, Any]) -> list[dict[str, Any]]:
        first = bisect_left(self._instruction_addresses, row["preferred_va"])
        last = bisect_left(self._instruction_addresses, row["range_end"], first)
        return [
            self._instructions[address]
            for address in self._instruction_addresses[first:last]
        ]

    def _function_blocks(self, row: dict[str, Any]) -> list[dict[str, Any]]:
        first = bisect_left(self._block_addresses, row["preferred_va"])
        last = bisect_left(self._block_addresses, row["range_end"], first)
        return [self._blocks[address] for address in self._block_addresses[first:last]]

    def _function_edges(self, address: int) -> list[tuple[int, int | None, str, str]]:
        return self._edges_by_function.get(address, [])

    def _entry_bytes_hex(self, row: dict[str, Any], limit: int = 64) -> str:
        cursor = row["preferred_va"]
        end = min(row["range_end"], cursor + limit)
        chunks: list[str] = []
        while cursor < end:
            instruction = self._instructions.get(cursor)
            if instruction is None or cursor + instruction["size"] > end:
                break
            chunks.append(instruction["bytes"].lower())
            cursor += instruction["size"]
        return "".join(chunks)

    def search(self, pattern: str) -> list[FunctionEntry]:
        needle = pattern.lower()
        entries = []
        for address, row in sorted(self._functions.items()):
            entry = self._entry(address, row)
            searchable = " ".join(
                [self._name(address), entry.address, normalize_address(entry.address), *row["sources"],
                 str(row.get("translation_status", ""))]
            ).lower()
            if needle in searchable:
                entries.append(entry)
        return entries

    def unimplemented(self, filter_pattern: str | None = None) -> list[FunctionEntry]:
        # Win2Win admission is not source-level implementation status. Every
        # indexed function remains a reconstruction candidate until the reagent
        # session records it as complete.
        return self.search(filter_pattern or "")

    def remaining(self, class_name: str | None = None) -> list[FunctionEntry]:
        return self.search(class_name or "")

    def get_context(self, target: str) -> AnalysisArtifact:
        address, row = self._resolve(target)
        callers = self.xrefs_to(target)
        callees = self.xrefs_from(target)
        imports = [
            {"site": self._address(source), "symbol": detail, "kind": kind}
            for source, edge_target, kind, detail in self._function_edges(address)
            if edge_target is None
            and kind in {"call_import", "jump_import"}
        ]
        gaps = self._gaps(address, row)
        payload = {
            "schema_version": 1,
            "kind": "function-context",
            "target": self._address(address),
            "function": {
                "address": self._address(address),
                "name": self._name(address),
                "signature": "",
                "calling_convention": "guest-x86",
                "callers": [{"addr": item.address, "name": item.name, "ref_type": item.ref_type} for item in callers],
                "callees": [{"addr": item.address, "name": item.name, "ref_type": item.ref_type} for item in callees],
            },
            "globals": [],
            "strings": [],
            "origin": str(self._index_path),
            "gaps": [asdict(gap) for gap in gaps],
            "win2win": {
                "image_sha256": self._index.get("image_sha256"),
                "rva": row["rva"],
                "preferred_va": row["preferred_va"],
                "range_end": row["range_end"],
                "range_note": self._index.get("range_note", ""),
                "sources": row["sources"],
                "trace_hits": row.get("trace_hits", 0),
                "admitted_instructions": row.get("admitted_instructions", 0),
                "translation_status": row.get("translation_status", "unknown"),
                "blocking_forms": row["blocking_forms"],
                "entry_bytes_hex": self._entry_bytes_hex(row),
                "imports": imports,
                "report_provenance": self._report_provenance_by_function.get(address, []),
            },
        }
        return AnalysisArtifact("function-context", self._address(address), json.dumps(payload, sort_keys=True))

    def _relevant_reports(self, row: dict[str, Any]) -> list[dict[str, Any]]:
        return self._reports_by_function.get(row["preferred_va"], [])

    def _gaps(self, address: int, row: dict[str, Any]) -> list[EvidenceGap]:
        function = normalize_address(self._address(address))
        gaps: list[EvidenceGap] = []
        if not self._function_instructions(row):
            gaps.append(EvidenceGap(function, "No staged Win2Win CFG instructions cover this function",
                                    str(self._index_path), "unavailable"))
        for form in row["blocking_forms"]:
            gaps.append(EvidenceGap(function, f"Unsupported Win2Win form: {form}", str(self._index_path),
                                    "unsupported"))
        for report in self._relevant_reports(row):
            if report["budget_exhausted"]:
                gaps.append(
                    EvidenceGap(function, "Win2Win CFG discovery budget was exhausted", report["path"], "limit")
                )
        for origin, diagnostic, site in self._diagnostics_by_function.get(address, []):
            gaps.append(EvidenceGap(function, f"Win2Win CFG diagnostic: {diagnostic}", origin,
                                    "query_failed", normalize_address(self._address(site))))
        for source, target, kind, detail in self._function_edges(address):
            if target is None and "indirect" in kind:
                gaps.append(EvidenceGap(function, detail or f"Unresolved {kind}", str(self._index_path),
                                        "unresolved_call", normalize_address(self._address(source))))
        return gaps

    def get_cfg(self, target: str) -> AnalysisArtifact | None:
        address, row = self._resolve(target)
        blocks = self._function_blocks(row)
        if not blocks:
            return None
        starts = [block["start"] for block in blocks]

        def containing(value: int) -> int | None:
            position = bisect_right(starts, value) - 1
            if position < 0 or value >= blocks[position]["end"]:
                return None
            return position

        outgoing_by_block: list[set[int]] = [set() for _ in blocks]
        for source, edge_target, _kind, _detail in self._function_edges(address):
            if edge_target is None:
                continue
            source_index, target_index = containing(source), containing(edge_target)
            if source_index is not None and target_index is not None and source_index != target_index:
                outgoing_by_block[source_index].add(target_index)
        data = []
        for index, block in enumerate(blocks):
            data.append(
                {
                    "index": index,
                    "start": block["start"],
                    "end": block["end"],
                    "instructions": block.get("instructions", []),
                    "out": sorted(outgoing_by_block[index]),
                }
            )
        payload = {"schema_version": 1, "data": data, "origin": str(self._index_path)}
        return AnalysisArtifact("cfg", self._address(address), json.dumps(payload, sort_keys=True))

    def get_vtable(self, target: str) -> AnalysisArtifact | None:
        return None

    def get_global(self, target: str) -> AnalysisArtifact | None:
        return None

    def search_strings(self, pattern: str) -> AnalysisArtifact | None:
        return None

    def get_pcode(self, target: str) -> AnalysisArtifact | None:
        return None
