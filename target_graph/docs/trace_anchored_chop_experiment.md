# Trace-anchored chop experiment

**Branch:** `experiment/callstack-sensitive-chop`

**Status:** methodology and backend ablation only. Neither backend in this
document is automatically eligible for weak-label generation.

## Question being tested

A crash often ends in a shared allocator, string routine, assertion helper,
or error handler. A backward slice from that sink can consequently be much
larger than the vulnerability-specific explanation.

The experiment does **not** move the approved fault target to whichever
earlier trace point happens to have a small slice. Instead it keeps the sink
fixed and treats earlier trace-prefix instructions as source hypotheses:

```text
source hypothesis s ---- dependence paths ----> approved crash sink t

chop(s, t) = forward_slice(s) ∩ backward_slice(t)
```

This is the standard program-chopping formulation. It avoids silently
changing the learning question from "relevant to this approved target" to
"relevant to a size-selected surrogate target."

The ordered trace is cut at the **last** occurrence of the target BB. Source
hypotheses are selected before that occurrence. Since a BB trace proves only
BB execution, not execution of every instruction in that BB, proposed
instructions are screened through the already validated full-SVF backward
slice. Calls at observed function transitions are preferred; otherwise only
the nearest value-flow instruction in a BB is proposed. This is a bounded
heuristic for criteria selection, not a dependence analysis.

## External analysis cores

Both external projects are checked out as exact git submodules. Docker builds
copy those checkouts and do not clone mutable upstream state.

| Core | Pinned revision | License | Experiment |
| --- | --- | --- | --- |
| [SVF 2.9](https://github.com/SVF-tools/SVF/tree/0e56bc038bf207a1ca320b5f5ad241e13ab33e14) | `0e56bc038bf207a1ca320b5f5ad241e13ab33e14` | AGPL-3.0 | Upstream `SrcSnkDDA` context-matched value-flow source/sink analysis |
| [DG](https://github.com/mchalupa/dg/tree/dc3615d03fedfce62f37604b45d22e31c9d7e557) | `dc3615d03fedfce62f37604b45d22e31c9d7e557` | MIT | Upstream interprocedural pointer/data/control dependence graph and `WalkAndMark` forward/backward walks |

Project-owned native files are adapters only. They resolve
`target_graph.inst_id`, invoke the upstream core, project native nodes back to
canonical LLVM/BB identities, enforce output limits, and serialize evidence.
They do not create points-to facts, dependence edges, summary edges, or a new
graph-traversal algorithm.

## Important negative findings

### SVF `SrcSnkDDA` is not a general arbitrary-instruction chop

`SrcSnkDDA` uses SVF's `SaberSVFGBuilder`, which is specialized for
source/sink bug checkers such as leak/free analysis. The builder removes or
rewrites classes of SVFG edges for that purpose. On the validated cJSON case,
trace anchors that reach the sink in the existing full SVFG produced zero
reachable `SrcSnkDDA` chops.

This is valid negative evidence. It must not be repaired by adding a custom
SVFG traversal and still calling the result upstream `SrcSnkDDA`.

### DG is not call-stack-sensitive and currently crashes on real cJSON BC

DG supplies genuine interprocedural data and control dependence, but its
`WalkAndMark` reachability is not the call-string-sensitive two-pass SDG
algorithm and is not restricted to the PoC's observed call stack. The adapter
therefore reports:

```json
{
  "interprocedural": true,
  "context_sensitive": false,
  "observed_call_stack_restricted": false
}
```

DG and the adapter compile successfully with the project's LLVM 14 image.
However, both the adapter and DG's unmodified `llvm-slicer` crash on
`cJSON-1.7.8_cJSON_CVE-2019-11835/cjson_test.bc` while DG adds def-use edges.
The official CLI backtrace ends in `LLVMDependenceGraph::addDefUseEdges`.
This reproduces the earlier DG-sidecar observation that the backend succeeds
on only a small subset of the 30 cases. A crash produces no validated chop
JSON and therefore cannot become a label.

## Why not choose a new target by slice size?

Walking backward through trace BBs and choosing the first instruction whose
backward slice is "small enough" introduces several problems:

- slice size is not causal evidence and the threshold becomes a hidden label;
- the selected target changes across builds, optimizations, and analysis
  backends;
- one traced BB can contain multiple instructions, not all necessarily
  executed;
- slice size is not monotonic along the dynamic trace;
- an earlier point can omit the faulty write/read while producing an
  attractively small slice;
- choosing the minimum after examining many criteria creates selection bias.

It is still useful to report slice/chop size as a diagnostic. The smallest
reachable chop is exported, but explicitly marked as neither a replacement
target nor a trainable label.

## Commands and evidence

Initialize the exact external sources and build both optional images:

```bash
git submodule update --init --recursive target_graph/third_party/SVF \
  target_graph/third_party/dg

cd target_graph
docker build -t target-graph:svf-llvm14 \
  -f docker/svf-llvm14/Dockerfile .
docker build -t target-graph:dg-llvm14 \
  -f docker/dg-llvm14/Dockerfile .
```

Run the fixed-target experiments only after the ordinary SVF result has been
validated:

```bash
bash scripts/svf_chop.sh --case CASE_ID --target-inst BB_ID:ORDINAL
bash scripts/dg_chop.sh  --case CASE_ID --target-inst BB_ID:ORDINAL
```

The sidecars refuse to overwrite a completed raw/final result:

```text
cases/CASE_ID/svf_chop_backend/
  anchors.json
  chop_raw.json
  svf_chops.json

cases/CASE_ID/dg_chop_backend/
  anchors.json
  chop_raw.json
  dg_chops.json
```

Every final file binds the bitcode, trace, BB map, instruction map, baseline
SVF slice, anchor proposal, and native output by SHA-256. Unknown identities,
partial traversal, target mismatch, backend-semantic overclaims, timeout, or
native crash fail closed.

## Recommended label study

Do not collapse all relations into one binary label yet. Preserve separate
views with explicit provenance:

| View | Meaning | Current role |
| --- | --- | --- |
| `trace_only` | PoC dynamic BB coverage | coverage baseline, not dependence |
| `svf_backward` | static backward value flow to fixed target | static baseline |
| `trace ∩ svf_backward` | executed value-flow candidates | current primary weak-positive view |
| `cfg_backward` | intraprocedural reachability | structural ablation only |
| `trace ∩ cfg_backward ∩ svf_backward` | conservative agreement | high-precision/low-recall ablation |
| `dg_backward` | interprocedural data + control dependence | unavailable when DG fails |
| `trace ∩ dg_chop(s,t)` | executed source-to-fixed-sink dependence | diagnostic until DG is stable |

Absence from SVF, CFG, or a chop must remain **unknown**, not a negative
vulnerability label. For model-facing data, relation membership should be
separate features or supervision channels plus a confidence/provenance field;
unioning CFG and SVF destroys the distinction between control reachability and
value flow, while intersecting them can remove valid interprocedural paths.

Before promotion, report per case: completion status, target/anchor identity,
slice and chop sizes, trace intersection, backend disagreement, timeout/peak
RSS, and manual agreement with the patched diff or known root-cause region.

## What would actually address shared sinks robustly?

The present BB trace does not contain enough information to reconstruct an
exact dynamic call stack in the presence of recursion, indirect calls, or a
shared callee. A stronger next experiment should add callsite/call-entry and
return events to the existing instrumentation, then use the observed stack as
**evidence for anchor selection and validation**. It should still delegate
static dependence and realizable-path computation to an established tool.

Classic SDG two-pass slicing and later call-stack-sensitive slicing are the
appropriate literature baselines. Neither current adapter should be described
as implementing those algorithms.
