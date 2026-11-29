#!/usr/bin/env bash
# Build script for lrzip-0.631 (Target: lrzip)
set -euo pipefail

SRC_DIR="${1:?SRC_DIR required}"
OUT_DIR="${2:?OUT_DIR required}"
BUILD_ID="${3:?BUILD_ID required}"

TARGET_OUT="${OUT_DIR}/lrzip"
mkdir -p "${TARGET_OUT}"
BUILD_TMP=$(mktemp -d /tmp/lrzip_build_XXXXXX)
trap 'rm -rf "${BUILD_TMP}"' EXIT

apt-get update -qq && apt-get install -y -qq liblzo2-dev libbz2-dev >/dev/null

cd "${BUILD_TMP}"
cp -r "${SRC_DIR}/." .

export LLVM_COMPILER=clang
./autogen.sh
./configure CC=wllvm CXX=wllvm++ CFLAGS="-g -O1" CXXFLAGS="-g -O1" --disable-shared --disable-asm
make -j"$(nproc)" -C lzma/C
make -j"$(nproc)" lrzip
extract-bc lrzip
cp lrzip.bc "${TARGET_OUT}/lrzip.bc"
cp lrzip "${TARGET_OUT}/lrzip_base"

export TARGET_GRAPH_BUILD_ID="${BUILD_ID}"
export TARGET_GRAPH_OUT_DIR="${TARGET_OUT}"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-tag" -o "${TARGET_OUT}/lrzip.bc" "${TARGET_OUT}/lrzip.bc"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-trace" -o "${TARGET_OUT}/lrzip_trace.bc" "${TARGET_OUT}/lrzip.bc"
clang++ -g -O1 -fsanitize=address -no-pie \
    "${TARGET_OUT}/lrzip_trace.bc" \
    /usr/lib/x86_64-linux-gnu/liblzo2.a /usr/lib/x86_64-linux-gnu/libbz2.a -lz -lm -lpthread \
    -Wl,--whole-archive,/usr/local/lib/libtarget_graph_trace.a,--no-whole-archive \
    -o "${TARGET_OUT}/lrzip_inst"

echo "[BUILD][lrzip] Finished building lrzip in ${TARGET_OUT}"
