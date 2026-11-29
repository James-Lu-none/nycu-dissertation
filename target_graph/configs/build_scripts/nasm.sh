#!/usr/bin/env bash
# Build script for nasm-2.14rc0 (Target: nasm)
set -euo pipefail

SRC_DIR="${1:?SRC_DIR required}"
OUT_DIR="${2:?OUT_DIR required}"
BUILD_ID="${3:?BUILD_ID required}"

TARGET_OUT="${OUT_DIR}/nasm"
mkdir -p "${TARGET_OUT}"
BUILD_TMP=$(mktemp -d /tmp/nasm_build_XXXXXX)
trap 'rm -rf "${BUILD_TMP}"' EXIT

cd "${BUILD_TMP}"
cp -r "${SRC_DIR}/." .

export LLVM_COMPILER=clang
./autogen.sh
cp /usr/share/misc/config.guess /usr/share/misc/config.sub autoconf/ 2>/dev/null || true
./configure CC=wllvm CFLAGS="-g -O1"
make -j"$(nproc)" nasm
extract-bc nasm
cp nasm.bc "${TARGET_OUT}/nasm.bc"
cp nasm "${TARGET_OUT}/nasm_base"

export TARGET_GRAPH_BUILD_ID="${BUILD_ID}"
export TARGET_GRAPH_OUT_DIR="${TARGET_OUT}"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-tag" -o "${TARGET_OUT}/nasm.bc" "${TARGET_OUT}/nasm.bc"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-trace" -o "${TARGET_OUT}/nasm_trace.bc" "${TARGET_OUT}/nasm.bc"
clang -g -O1 -fsanitize=address -no-pie \
    "${TARGET_OUT}/nasm_trace.bc" -lm \
    -Wl,--whole-archive,/usr/local/lib/libtarget_graph_trace.a,--no-whole-archive \
    -o "${TARGET_OUT}/nasm_inst"

echo "[BUILD][nasm] Finished building nasm in ${TARGET_OUT}"
