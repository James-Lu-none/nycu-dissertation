#!/usr/bin/env bash
# run_all.sh - 一鍵重新產生所有 Docker 編譯映像、benchmark artifacts、追蹤結果、SVF 切片與弱監督標籤。
#
# 用法:
#   bash scripts/run_all.sh [--skip-docker-build] [--skip-build] [--fetch-force] [--trace-jobs N] [--svf-jobs N]
#
# 整體流程與輸出路徑總覽:
#   1. docker build (llvm14 / svf-llvm14)
#                              -> 編譯 libtarget_graph_trace.{a,so}、BBIdentityPass.so、targetgraph-svf
#                              -> 輸出 Docker 映像: target-graph:llvm14、target-graph:svf-llvm14
#   2. fetch_sources.py        -> sources_pool/<source_id>/ 與 sources/<source_id>
#   3. build_sources.py        -> build_artifacts/<source_id>/<binary>/
#                                 (含已貼標 <bin>.bc, <bin>_trace.bc, <bin>_inst, <bin>_base,
#                                  bb_map.jsonl, inst_map.jsonl, pass_summary.json)
#   4. materialize_cases.py    -> cases/<case_id>/
#                                 (匯整 src/, <bin>.bc, <bin>_inst, bb_map.jsonl, inst_map.jsonl, poc)
#   5. run_trace.py            -> cases/<case_id>/
#                                 (trace_crash.txt, crash_stderr.txt, trace_exit_code.txt,
#                                  trace_run.json, trace_bbs.json)
#   6. evaluate_svf.py         -> cases/<case_id>/svf_backend/
#                                 (svfg_raw.json, svf_slice.json, svf.stdout.log, svf.stderr.log)
#                                 與總表 reports/svf_backend_evaluation/{svf_summary.json,svf_summary.csv,README.md}
#   7. audit_and_label.py      -> cases/<case_id>/
#                                 (audit.json, target_diagnostics.json, 以及通過時產出 svf_weak_labels.json)
#                                 與總表 reports/weak_labels_audit/audit_summary.json

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

SKIP_DOCKER_BUILD=0
SKIP_BUILD=0
FETCH_FORCE=0
TRACE_JOBS=6
SVF_JOBS=4

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-docker-build)
      SKIP_DOCKER_BUILD=1
      shift
      ;;
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    --fetch-force)
      FETCH_FORCE=1
      shift
      ;;
    --trace-jobs)
      TRACE_JOBS="$2"
      shift 2
      ;;
    --svf-jobs)
      SVF_JOBS="$2"
      shift 2
      ;;
    -h|--help)
      sed -n '2,29p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

PYTHON_BIN="${VIRTUAL_ENV:-/home/user/workspace/.venv}/bin/python3"
if [[ ! -x "${PYTHON_BIN}" ]]; then
  PYTHON_BIN="python3"
fi

if [[ "${SKIP_DOCKER_BUILD}" -eq 0 ]]; then
  echo "=================================================="
  echo "[1/7] Build LLVM Pass, Trace Runtime, and SVF Docker images"
  echo "  -> Compiles: src/target_graph/llvm/{trace_runtime/trace_runtime.c,passes/BBIdentityPass.cpp}"
  echo "               src/target_graph/svf/svf_target_slice.cpp (targetgraph-svf)"
  echo "  -> Output:   Docker images target-graph:llvm14 & target-graph:svf-llvm14"
  echo "=================================================="
  docker build -f docker/llvm-build/Dockerfile -t target-graph:llvm14 .
  docker build -f docker/svf-llvm14/Dockerfile -t target-graph:svf-llvm14 .
else
  echo "[1/7] Skipping Docker image build (--skip-docker-build)"
fi

echo "=================================================="
echo "[2/7] Fetch / verify upstream source code"
echo "  -> Output: ${ROOT_DIR}/sources_pool/<source_id>/"
echo "  -> Symlink: ${ROOT_DIR}/sources/<source_id>"
echo "=================================================="
if [[ "${FETCH_FORCE}" -eq 1 ]]; then
  "${PYTHON_BIN}" scripts/fetch_sources.py --force
else
  "${PYTHON_BIN}" scripts/fetch_sources.py
fi

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
  echo "=================================================="
  echo "[3/7] Build bitcode, BB/Inst maps, and instrumented binaries (--force)"
  echo "  -> Output: ${ROOT_DIR}/build_artifacts/<source_id>/<binary>/"
  echo "     Files:  <bin>.bc, <bin>_trace.bc, <bin>_inst, <bin>_base,"
  echo "             bb_map.jsonl, inst_map.jsonl, pass_summary.json"
  echo "=================================================="
  "${PYTHON_BIN}" scripts/build_sources.py --force
else
  echo "[3/7] Skipping build_sources.py (--skip-build)"
fi

echo "=================================================="
echo "[4/7] Materialize 30 benchmark cases (always overwrites)"
echo "  -> Output: ${ROOT_DIR}/cases/<case_id>/"
echo "     Files:  src/, <bin>.bc, <bin>_inst, <bin>_base,"
echo "             bb_map.jsonl, inst_map.jsonl, pass_summary.json, poc"
echo "=================================================="
"${PYTHON_BIN}" scripts/materialize_cases.py

echo "=================================================="
echo "[5/7] Execute PoC traces (direct BB-ID mode, jobs=${TRACE_JOBS})"
echo "  -> Output: ${ROOT_DIR}/cases/<case_id>/"
echo "     Files:  trace_crash.txt, crash_stderr.txt, trace_exit_code.txt,"
echo "             trace_run.json, trace_bbs.json"
echo "=================================================="
"${PYTHON_BIN}" scripts/run_trace.py --jobs "${TRACE_JOBS}"

echo "=================================================="
echo "[6/7] Run SVF backward value-flow slicing (jobs=${SVF_JOBS})"
echo "  -> Output (per case): ${ROOT_DIR}/cases/<case_id>/svf_backend/"
echo "     Files:             svfg_raw.json, svf_slice.json, svf.stdout.log, svf.stderr.log"
echo "  -> Output (summary):  ${ROOT_DIR}/reports/svf_backend_evaluation/"
echo "     Files:             svf_summary.json, svf_summary.csv, README.md"
echo "=================================================="
"${PYTHON_BIN}" scripts/evaluate_svf.py --jobs "${SVF_JOBS}"

echo "=================================================="
echo "[7/7] Audit oracle/target hits and generate SVF weak labels"
echo "  -> Output (per case): ${ROOT_DIR}/cases/<case_id>/"
echo "     Files:             audit.json, target_diagnostics.json,"
echo "                        svf_weak_labels.json (if PASSED)"
echo "  -> Output (summary):  ${ROOT_DIR}/reports/weak_labels_audit/audit_summary.json"
echo "=================================================="
"${PYTHON_BIN}" scripts/audit_and_label.py

echo "=================================================="
echo "[DONE] All artifacts and reports regenerated."
echo "=================================================="
