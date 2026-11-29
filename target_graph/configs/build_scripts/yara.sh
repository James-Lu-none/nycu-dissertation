#!/usr/bin/env bash
# Build script for yara-3.7.1 (Target: yara)
set -euo pipefail

SRC_DIR="${1:?SRC_DIR required}"
OUT_DIR="${2:?OUT_DIR required}"
BUILD_ID="${3:?BUILD_ID required}"

TARGET_OUT="${OUT_DIR}/yara"
mkdir -p "${TARGET_OUT}"
BUILD_TMP=$(mktemp -d /tmp/yara_build_XXXXXX)
trap 'rm -rf "${BUILD_TMP}"' EXIT

cd "${BUILD_TMP}"
cp -r "${SRC_DIR}/." .

export LLVM_COMPILER=clang
./bootstrap.sh
./configure CC=wllvm CFLAGS="-g -O1" --disable-shared --without-crypto
make -j"$(nproc)"
extract-bc yara
cp yara.bc "${TARGET_OUT}/yara.bc"
cp yara "${TARGET_OUT}/yara_base"

export TARGET_GRAPH_BUILD_ID="${BUILD_ID}"
export TARGET_GRAPH_OUT_DIR="${TARGET_OUT}"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-tag" -o "${TARGET_OUT}/yara.bc" "${TARGET_OUT}/yara.bc"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-trace" -o "${TARGET_OUT}/yara_trace.bc" "${TARGET_OUT}/yara.bc"
clang -g -O1 -fsanitize=address -no-pie \
    "${TARGET_OUT}/yara_trace.bc" -lm -lpthread \
    -Wl,--whole-archive,/usr/local/lib/libtarget_graph_trace.a,--no-whole-archive \
    -o "${TARGET_OUT}/yara_inst"

echo "[BUILD][yara] Finished building yara in ${TARGET_OUT}"
