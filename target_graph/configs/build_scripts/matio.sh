#!/usr/bin/env bash
# Build script for matio-1.5.13 (Target: matdump)
set -euo pipefail

SRC_DIR="${1:?SRC_DIR required}"
OUT_DIR="${2:?OUT_DIR required}"
BUILD_ID="${3:?BUILD_ID required}"

TARGET_OUT="${OUT_DIR}/matdump"
mkdir -p "${TARGET_OUT}"
BUILD_TMP=$(mktemp -d /tmp/matio_build_XXXXXX)
trap 'rm -rf "${BUILD_TMP}"' EXIT

cd "${BUILD_TMP}"
cp -r "${SRC_DIR}/." .

export LLVM_COMPILER=clang
./autogen.sh
./configure CC=wllvm CFLAGS="-g -O1" --disable-shared --with-zlib=/usr
make -j"$(nproc)" -C getopt
make -j"$(nproc)" -C src
make -j"$(nproc)" -C tools matdump
extract-bc tools/matdump
cp tools/matdump.bc "${TARGET_OUT}/matdump.bc"
cp tools/matdump "${TARGET_OUT}/matdump_base"

export TARGET_GRAPH_BUILD_ID="${BUILD_ID}"
export TARGET_GRAPH_OUT_DIR="${TARGET_OUT}"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-tag" -o "${TARGET_OUT}/matdump.bc" "${TARGET_OUT}/matdump.bc"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-trace" -o "${TARGET_OUT}/matdump_trace.bc" "${TARGET_OUT}/matdump.bc"
clang -g -O1 -fsanitize=address -no-pie \
    "${TARGET_OUT}/matdump_trace.bc" -lz -lm \
    -Wl,--whole-archive,/usr/local/lib/libtarget_graph_trace.a,--no-whole-archive \
    -o "${TARGET_OUT}/matdump_inst"

echo "[BUILD][matio] Finished building matdump in ${TARGET_OUT}"
