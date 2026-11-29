# SVF-2.9 / LLVM14 backend (Phase 1)

**Status:** independent, exploratory SVFG-based value-flow extractor. Do not
replace the full graph, DG baseline, dynamic PoC trace or training labels.
Implementation is based on the existing DG sidecar branch
`refactor/target-graph-dg-backend` and uses its *identity-only* LLVM pass.

## Why SVF and why version 2.9?

The preliminary DG evaluation succeeded in 2/30 cases, with 10 timeouts,
7 segfaults, 1 abort, 9 original-target-ID failures and 1 survivor mismatch.
Those results are NOT evidence that SVF is faster or more accurate. In
particular, target-ID failures need fixing regardless of analysis backend.

SVF's upstream `SVF-2.9` release (commit
`0e56bc038bf207a1ca320b5f5ad241e13ab33e14`) officially targets LLVM
14. This avoids changing the original WLLVM / LLVM14 compilation pipeline.

SVF is distributed under the GNU AGPL license. Review licensing obligations
before distributing linked binaries or derivative implementations.

## Architecture

```text
Original WLLVM whole-program BC (*.bc) — never rewrite original
    |
    +-- Existing LLVM API graph/BB mapping, PoC trace [unchanged]
    |
    +-- LLVM BBIdentityPass (identity/debug-provenance tagging ONLY)
            original tagged BC + inst_map.jsonl + bb_map.jsonl
            |
            +-- Python preflight validates selected target and build IDs
            |
            +-- Native SVF-2.9 analysis (C++ linked to SvfLLVM)
                   SVFIRBuilder
                    -> AndersenWaveDiff
                    -> SVFGBuilder::buildFullSVFG
                    -> reverse traversal on incoming native SVFG edges
                        from ALL SVFG nodes mapped to target instruction
                    -> svfg_raw.json (full SVFG node/edge evidence)
            |
            +-- Python fail-closed validation of native SVFG graph
                  -> svf_slice.json (EXPLORATORY_ONLY)
```

**Exact scope:** SVFG backward **value flow**, NOT full program dependence
slicing, not complete control dependence, and not a call-context-precise
interprocedural SDG. Phi/memory summary nodes may be unmapped to any single
original LLVM instruction. The raw graph retains their SVFG identities;
`svf_slice.json` projects only nodes with explicit original LLVM identities.
Missing nodes, candidate faults and unresolved memory must NOT become
negative vulnerability labels.

### Original graph identity / relocated cases

**Important for ASARUBBO aliases and repeated CVEs:** the existing
`TargetGraphPass` derives each BB ID as SHA256 of
`build_id:module_name:function:BB_ordinal`, where the complete module path
is significant. Directory aliases are not safe hashing inputs.

`BBIdentityPass` writes `target_graph.inst_id` metadata directly into the
same whole-program bitcode analyzed by SVF. `inst_map.jsonl` records the
instruction's opcode, owning LLVM function, DebugLoc, and inline call-site
chain. Before launching Andersen, preflight rejects targets absent from the
instruction map and instruction-map BB identities absent from `bb_map.jsonl`.
The final validator binds the bitcode, instruction map, BB map, and raw SVFG
evidence by SHA-256. This is an identity/provenance bridge, **not** a custom
dependence analysis.

## Build

```bash
cd target_graph

docker build -t target-graph:llvm14 \
  -f docker/llvm-build/Dockerfile .

docker build -t target-graph:svf-llvm14 \
  -f docker/svf-llvm14/Dockerfile .
```

The second build compiles upstream SVF-2.9, its matching `extapi.bc` external-function model, and the C++ adapter using LLVM14/Z3. It intentionally does NOT download a modern SVF master.

## One case

Use the original `scripts/build.sh` to create the case's whole-program bitcode.
Do not silently recompile another `.bc` with different flags.

Review the source/inline owning function and PoC evidence. Exact instruction
IDs are of the form `0123456789abcdef:ordinal`. A fault source line alone is
insufficient when multiple inlined instructions share the location.

```bash
bash scripts/svf_slice.sh \
  --case CASE_ID \
  --target-inst 'SELECTED_ORIGINAL_BB:INSTRUCTION_ORDINAL' \
  --timeout-sec 120 \
  --max-nodes 100000 \
  --max-edges 300000

PYTHONPATH=src python -m target_graph.svf.compare \
  --case-dir cases/CASE_ID \
  --target-inst 'SELECTED_ORIGINAL_BB:INSTRUCTION_ORDINAL'
```

```text
cases/CASE_ID/svf_backend/
  svfg_raw.json     # native SVFG node IDs, edge kinds, mapped/unmapped nodes
  svf.stdout.log
  svf.stderr.log
  svf_image_id.txt
  targetgraph_svf.sha256
  extapi_bc.sha256
  svf_slice.json    # projection to original instructions/BBs; exploratory
```

## Experimental upstream-SVF ICFG sidecar

`scripts/svf_icfg.sh` builds the upstream SVF ICFG after AndersenWaveDiff has
resolved indirect calls, then performs backward reachability from the exact
metadata-tagged target instruction.  The adapter exports native `INTRA`,
`CALL`, and `RETURN` edges together with canonical callsite instruction IDs.
It does not reconstruct call edges itself.

```bash
bash scripts/svf_icfg.sh \
  --case CASE_ID \
  --target-inst 'SELECTED_ORIGINAL_BB:INSTRUCTION_ORDINAL'
```

```text
cases/CASE_ID/icfg_backend/
  icfg_raw.json
  icfg_slice.json
  icfg.stdout.log
  icfg.stderr.log
  svf_image_id.txt
  targetgraph_svf_icfg.sha256
  extapi_bc.sha256
```

The current traversal is deliberately context-insensitive.  It does not
balance matching `CALL`/`RETURN` callsite IDs and is not restricted to an
observed PoC call stack.  It is therefore structural reachability evidence,
not a positive vulnerability label.

On `cJSON-1.7.8_cJSON_CVE-2019-11835`, the first validated run produced:

- 5,193 total upstream ICFG nodes;
- 2,542 reverse-reachable ICFG nodes and 2,894 traversed edges;
- 63 `CALL`, 39 `RETURN`, and 2,792 `INTRA` edges;
- 542/961 canonical BBs in the projected ICFG set;
- 57/57 traced BBs retained by `trace ∩ ICFG`;
- 8/8 existing `trace ∩ SVF` BBs retained by `trace ∩ SVF ∩ ICFG`.

This result demonstrates both that interprocedural callers are no longer
systematically discarded and that an unmatched context-insensitive ICFG BFS
is too broad to filter this case.  The old intraprocedural CFG set must remain
a target-function-local ablation; the new ICFG sidecar must also remain an
ablation until an established callsite-balanced reachability core is used.

When the target is absent from `inst_map.jsonl`, the script fails BEFORE
expensive pointer analysis. In the current 30-case rebuild, this gate rejected
four stale targets rather than running SVF against the wrong instruction.
The backend directory is rebuilt cleanly; a completed `svf_slice.json` is
never silently reused.

The C++ extractor has bounded visited-node and edge counts. The process
also has a wall-clock timeout; a timeout, crash, ambiguous identity or
incomplete report leaves no validated `svf_slice.json`.

## Weak-label candidate views

`audit_and_label.py` emits the following explicitly separated views:

- `trace_only_bbs`: dynamic coverage baseline, not a dependence label.
- `trace_intersect_svf_bbs`: primary weak-positive candidate set.
- `trace_intersect_intraprocedural_cfg_bbs`: CFG-only ablation.
- `trace_intersect_svf_intersect_intraprocedural_cfg_bbs`: conservative
  ablation that can omit interprocedural provenance.

The BB map contains only intraprocedural successors, not call/return edges.
Consequently CFG-derived sets must not be advertised as a complete ICFG or as
strictly better labels. Each accepted case also receives an
`artifact_manifest.json` and a transparent confidence tier based on exact
target DebugLoc evidence, ASan frame depth, and slice selectivity.

## Tests

```bash
PYTHONPATH=src python -m pytest \
  tests/unit/test_svf_validate.py tests/unit/test_svf_icfg.py -q
bash -n scripts/svf_slice.sh scripts/svf_icfg.sh
```

See `.github/workflows/target-graph-svf.yml` for native LLVM14 + SVF
build and a small compiled C sample. The true success criterion is
completion on real WLLVM bitcode, not merely the toy test.

## Evaluation gate before 300-case rollout

Start with a stratified subset from the existing 30 cases:

- Two successful cJSON cases for the identity/label sanity check.
- Cases with previously stale target IDs; ensure preflight correctly rejects.
- Large binutils/libtiff cases, measure time and peak RSS.
- C++ Bento4 and problematic libming cases; distinguish parser/analysis crash.
- Trace/inlining-ambiguous libming: do not claim target certainty.

For each case record: SVF build/analysis status, timeout, peak memory,
original & mapped instructions, unmapped SVFG nodes, SVFG edges, target
seed count, original BB coverage and comparison among trace-only, SVF-only,
intraprocedural CFG, and their explicitly named intersections.

Disagreement between CFG and SVF does not prove either is wrong: they compute
different relations, and the current CFG has no call/return edges. SVF backward value-flow
**must not be advertised as a full control/data backward slice**.

## Next, only if Phase 1 succeeds

1. Add *control dependence* via an established PDG analysis,
   explicitly retaining edge provenance.
2. Handle call/return matching if context sensitivity is needed, rather
   than claiming a context-sensitive result from raw reverse SVFG.
3. Validate a target-specific criterion with PoC evidence.
4. Add supervision conversion only after per-case acceptance tests. Do
   not auto-promote `EXPLORATORY_ONLY` to a trainable weak label.

The fixed-sink source-to-target experiments, their negative backend findings,
and the proposed multi-view label study are documented in
[`trace_anchored_chop_experiment.md`](trace_anchored_chop_experiment.md).
