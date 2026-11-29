#!/usr/bin/env bash
# Build script for sam2p-0.49.4 (Target: sam2p)
set -euo pipefail

SRC_DIR="${1:?SRC_DIR required}"
OUT_DIR="${2:?OUT_DIR required}"
BUILD_ID="${3:?BUILD_ID required}"

TARGET_OUT="${OUT_DIR}/sam2p"
mkdir -p "${TARGET_OUT}"
BUILD_TMP=$(mktemp -d /tmp/sam2p_build_XXXXXX)
trap 'rm -rf "${BUILD_TMP}"' EXIT

cd "${BUILD_TMP}"
cp -r "${SRC_DIR}/." .

export LLVM_COMPILER=clang
./configure CC=wllvm CXX=wllvm++ CFLAGS="-g -O1" CXXFLAGS="-g -O1 -fpermissive" --enable-lzw --enable-gif
make -j"$(nproc)" sam2p
extract-bc sam2p
cp sam2p.bc "${TARGET_OUT}/sam2p.bc"
cp sam2p "${TARGET_OUT}/sam2p_base"

export TARGET_GRAPH_BUILD_ID="${BUILD_ID}"
export TARGET_GRAPH_OUT_DIR="${TARGET_OUT}"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-tag" -o "${TARGET_OUT}/sam2p.bc" "${TARGET_OUT}/sam2p.bc"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-trace" -o "${TARGET_OUT}/sam2p_trace.bc" "${TARGET_OUT}/sam2p.bc"
clang++ -g -O1 -fsanitize=address -no-pie \
    "${TARGET_OUT}/sam2p_trace.bc" -lm \
    -Wl,--whole-archive,/usr/local/lib/libtarget_graph_trace.a,--no-whole-archive \
    -o "${TARGET_OUT}/sam2p_inst"

echo "[BUILD][sam2p] Finished building sam2p in ${TARGET_OUT}"
