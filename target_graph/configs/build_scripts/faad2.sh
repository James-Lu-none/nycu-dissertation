#!/usr/bin/env bash
# Build script for faad2-2.8.8 (Target: faad)
set -euo pipefail

SRC_DIR="${1:?SRC_DIR required}"
OUT_DIR="${2:?OUT_DIR required}"
BUILD_ID="${3:?BUILD_ID required}"

TARGET_OUT="${OUT_DIR}/faad"
mkdir -p "${TARGET_OUT}"
BUILD_TMP=$(mktemp -d /tmp/faad2_build_XXXXXX)
trap 'rm -rf "${BUILD_TMP}"' EXIT

cd "${BUILD_TMP}"
cp -r "${SRC_DIR}/." .

export LLVM_COMPILER=clang
./bootstrap
./configure CC=wllvm CFLAGS="-g -O1" --disable-shared
make -j"$(nproc)"
extract-bc frontend/faad
cp frontend/faad.bc "${TARGET_OUT}/faad.bc"
cp frontend/faad "${TARGET_OUT}/faad_base"

export TARGET_GRAPH_BUILD_ID="${BUILD_ID}"
export TARGET_GRAPH_OUT_DIR="${TARGET_OUT}"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-tag" -o "${TARGET_OUT}/faad.bc" "${TARGET_OUT}/faad.bc"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-trace" -o "${TARGET_OUT}/faad_trace.bc" "${TARGET_OUT}/faad.bc"
clang -g -O1 -fsanitize=address -no-pie \
    "${TARGET_OUT}/faad_trace.bc" -lm \
    -Wl,--whole-archive,/usr/local/lib/libtarget_graph_trace.a,--no-whole-archive \
    -o "${TARGET_OUT}/faad_inst"

echo "[BUILD][faad2] Finished building faad in ${TARGET_OUT}"
