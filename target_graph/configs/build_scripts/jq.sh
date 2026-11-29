#!/usr/bin/env bash
# Build script for jq-1.5 (Target: jq)
set -euo pipefail

SRC_DIR="${1:?SRC_DIR required}"
OUT_DIR="${2:?OUT_DIR required}"
BUILD_ID="${3:?BUILD_ID required}"

TARGET_OUT="${OUT_DIR}/jq"
mkdir -p "${TARGET_OUT}"
BUILD_TMP=$(mktemp -d /tmp/jq_build_XXXXXX)
trap 'rm -rf "${BUILD_TMP}"' EXIT

cd "${BUILD_TMP}"
cp -r "${SRC_DIR}/." .

export LLVM_COMPILER=clang
./configure CC=wllvm CFLAGS="-g -O1" --disable-shared --disable-maintainer-mode --with-oniguruma=no
make -j"$(nproc)"
extract-bc jq
cp jq.bc "${TARGET_OUT}/jq.bc"
cp jq "${TARGET_OUT}/jq_base"

export TARGET_GRAPH_BUILD_ID="${BUILD_ID}"
export TARGET_GRAPH_OUT_DIR="${TARGET_OUT}"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-tag" -o "${TARGET_OUT}/jq.bc" "${TARGET_OUT}/jq.bc"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-trace" -o "${TARGET_OUT}/jq_trace.bc" "${TARGET_OUT}/jq.bc"
clang -g -O1 -fsanitize=address -no-pie \
    "${TARGET_OUT}/jq_trace.bc" -lm \
    -Wl,--whole-archive,/usr/local/lib/libtarget_graph_trace.a,--no-whole-archive \
    -o "${TARGET_OUT}/jq_inst"

echo "[BUILD][jq] Finished building jq in ${TARGET_OUT}"
