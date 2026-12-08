# Win2Win evidence workflow

ReAgent can consume a staged Win2Win function inventory and CFG evidence without
modifying or launching Win2Win. This workflow is useful for indexing a PE32
target, exporting reviewable evidence, selecting bounded work batches, and
preparing function-level differential cases.

## Architecture boundary

Win2Win owns PE parsing, x86 decoding, CFG recovery, translation status, and its
native conformance harness. ReAgent's `Win2WinBackend` is a read-only adapter over
JSON artifacts produced by that work. It exposes inventory, symbol search,
cross-references, assembly, CFG, and structured function context when the staged
artifacts contain them.

All addresses exposed by the adapter are preferred-image virtual addresses. They
are not runtime ASLR addresses and are not guessed to be RVAs. The function index
binds the inventory to one image SHA-256 and preferred image layout.

Win2Win lift output is not source-level pseudocode. Consequently this backend
does not advertise decompilation and cannot by itself drive `re-agent reverse`.
Use a Ghidra/decompiler-capable backend when source reconstruction is required.
ReAgent does not currently ship a Ghidra + Win2Win composite backend; a project
that needs one must supply and validate its own.

## Stage a flat evidence bundle

Place the JSON objects directly in one directory; nested directories are not
scanned. The directory must contain:

- exactly one JSON mapping with schema `win2win.function-index.v1`;
- zero or more JSON mappings with schema `win2win.cfg.v1`;
- no non-mapping JSON files at the top level.

The function index supplies preferred VA/RVA ranges, callers, discovery sources,
trace counts, translation status, and blocking forms. Every staged CFG must
describe a 32-bit guest and match the index's preferred image base and image
size. Duplicate or overlapping functions, inconsistent VA/RVA values, and
mismatched CFG layouts fail explicitly.

An optional address map associates preferred VAs with recovered names. It is a
JSON mapping whose keys are hexadecimal preferred VAs and whose values are names
or objects containing `name` or `full_name`.

## Import a manifest and evidence packets

The base command is:

```text
re-agent import-win2win --export-dir <bundle-dir> --address-map <address-map.json> --manifest <inventory.manifest.json> --evidence <evidence-dir>
```

`--address-map` and `--evidence` are optional. `--limit N` takes the first `N`
functions in deterministic preferred-VA order. The manifest identity is the
target image SHA-256, not a claim that the inventory is complete.

Inventory limiting happens before differential matching and ranking. Combining
a low `--limit` with `--differential-report` can omit every reported candidate
and make the differential import fail; use an unbounded inventory unless the
preferred-VA cutoff is intentional.

Destination parents are created as needed. By default the evidence destination
must be new or empty; pass `--update-evidence` to incrementally refresh an
existing evidence directory (rewriting only changed packets and pruning stale
ones), `--no-packets` for fast index-only exports (`manifest.json` + TSV
indexes without per-function JSON files), or `--packets-for-batch <batch.json>`
to emit JSON packets only for a selected worker batch. When `orjson` is
installed, ReAgent automatically uses it to accelerate large `win2win.cfg.v1`
bundle loading and packet serialization (with automatic stdlib `json` fallback).
Import performs no model calls and does not require `re-agent.yaml`.

### Diff snapshots and export ranked breakpoint sites

Compare two Win2Win manifests to track newly admitted functions, edge deltas,
and newly closed `unresolved_call` gaps:

```text
re-agent diff-win2win --before <old.manifest.json> --after <new.manifest.json> --output <diff.json>
```

Export ranked `unresolved_call` sites (sorted by enclosing-function trace hits
descending, optionally filtered by `--min-trace-hits`, `--min-va`, `--max-va`,
and `--limit`, with optional `--cfg` for instruction bytes/disassembly) directly
into a native breakpoint site plan:

```text
re-agent export-sites --manifest <inventory.manifest.json> --min-va 0x00950000 --max-va 0x009dffff --out <sites.json>
```

### Add differential evidence

For the currently supported BFBC2 worker report schema, add:

```text
re-agent import-win2win --export-dir <bundle-dir> --manifest <inventory.manifest.json> --evidence <evidence-dir> --differential-report <worker-differential.json> --differential-limit 5 --function-cases <function-cases.json>
```

The differential report must use
`bfbc2.worker-function-differential.v1`, identify the same target SHA-256, and
contain valid entry-instruction hashes and structured cases. ReAgent augments
matching function evidence with differential provenance and generated-source
conflict keys.

Only passing, formally leaf functions are eligible for `--function-cases`.
Formal leaf status requires explicit zero-direct-call evidence, no outgoing
manifest call edge, and no `unresolved_call` gap. Eligible functions are ordered
by trace hits descending, then recovered size and address. `--differential-limit`
is a bound, not a coverage target.
`--function-cases` is meaningful only together with `--differential-report`.

## Evidence layout

With `--evidence <evidence-dir>`, the export contains:

```text
<evidence-dir>/
  INDEX.md
  manifest.json
  functions.tsv
  calls.tsv
  references.tsv
  gaps.tsv
  functions/
    <preferred-va>.json
```

The separately requested manifest and `evidence/manifest.json` describe the same
stored snapshot. Each function packet includes its identity, stored Win2Win
context and metrics, differential metadata when imported, and explicit gaps.
The TSV files are searchable indexes; the JSON packet remains the authoritative
per-function record.

## Assign non-overlapping batches

Split a reviewed manifest without backend or model calls:

```text
re-agent assign --manifest <inventory.manifest.json> --workers 4 --max-functions 8 --output <batch-dir>
```

The output directory must be new or empty. `index.json` records the exact parent
manifest SHA-256, rank policy, worker ownership, conflict keys, and any unassigned
functions. Each nonempty worker receives a loadable TargetPlan manifest.

Ranking favors known direct-call-free functions, trace hits, blocking status,
small admitted/instruction counts, caller count, and address in that stable
order. Functions sharing an explicit conflict key or generated source/code page
remain in one indivisible group. Work beyond capacity is reported rather than
silently dropped. `assign` creates inventories only; it does not launch agents or
merge their sessions.

## Interpret unresolved-call gaps

An `unresolved_call` gap means the stored analysis observed a call site whose
target was not established. It is neither proof that the call is unreachable nor
proof that translation failed. Inspect it in `gaps.tsv` and the corresponding
function packet, including the optional call-site address and origin.

Do not remove the gap merely to make a function rank as a leaf. Recover the
target in Win2Win or another evidence source, regenerate the staged artifacts,
and re-import the manifest. Differential selection deliberately excludes a
function with any unresolved-call gap, even when another metric says
`direct_calls: 0`.

## Run Win2Win function conformance

Run the generated subset from the Win2Win repository, using the exact target PE
whose SHA-256 was validated during import. First install the Unicorn test
dependency documented and pinned by that Win2Win checkout; the conformance
script imports Unicorn before processing command-line options.

```text
python <win2win-root>/tests/conformance.py --tool <win2win-host> --cxx <cxx-compiler> --out <scratch-dir> --target <target-pe32.exe> --function-cases <function-cases.json>
```

Use a new isolated scratch directory. On Windows, `<cxx-compiler>` may be `cl`
from a configured developer shell; use the compiler supported by the local
Win2Win checkout. The generated JSON has the stock top-level `functions` array
and omits ReAgent's result-only status fields.

Passing these bounded vectors is evidence for the supplied initial states and
observables. It is not proof for all inputs, concurrency schedules, callback
bodies, or whole-program behavior.

## Limitations

- The adapter is read-only and does not run Win2Win generation or tracing.
- It provides no decompilation. Reversal needs Ghidra or another
  decompiler-capable backend; no Ghidra + Win2Win composite ships with ReAgent.
- Preferred VAs are required; runtime ASLR addresses are not accepted as
  interchangeable inputs.
- Missing CFG records produce missing structural evidence, not inferred edges or
  instructions.
- Trace counts describe the captured route, not every game mode or execution.
- Differential import currently recognizes the BFBC2 worker-report schema above.
- Evidence export, assignment, and bounded conformance do not establish current
  whole-program coverage, first-frame fidelity, or playability.

### Historical BFBC2 snapshot example

The artifact often labeled `1716` was a specific BFBC2 evidence snapshot used to
exercise this pipeline. At that moment it contained 15,888 indexed functions,
32,372 stored call edges, and 10,133 explicit gaps. Those counts are an example
of the file formats and import scale only. They are not the current Win2Win
coverage total and must not be copied into progress or acceptance claims without
regenerating and recounting the latest artifacts.
