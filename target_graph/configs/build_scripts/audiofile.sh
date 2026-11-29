#!/usr/bin/env bash
# Build script for audiofile-0.3.6 (Target: sfconvert)
set -euo pipefail

SRC_DIR="${1:?SRC_DIR required}"
OUT_DIR="${2:?OUT_DIR required}"
BUILD_ID="${3:?BUILD_ID required}"

TARGET_OUT="${OUT_DIR}/sfconvert"
mkdir -p "${TARGET_OUT}"
BUILD_TMP=$(mktemp -d /tmp/audiofile_build_XXXXXX)
trap 'rm -rf "${BUILD_TMP}"' EXIT

cd "${BUILD_TMP}"
cp -r "${SRC_DIR}/." .

export LLVM_COMPILER=clang
autoreconf -fi
./configure CC=wllvm CXX=wllvm++ CFLAGS="-g -O1" CXXFLAGS="-g -O1 -std=c++11" LIBS="-lstdc++ -lm" --disable-shared --disable-docs
make -j"$(nproc)" -C libaudiofile
make -j"$(nproc)" -C sfcommands
extract-bc sfcommands/sfconvert
cp sfcommands/sfconvert.bc "${TARGET_OUT}/sfconvert.bc"
cp sfcommands/sfconvert "${TARGET_OUT}/sfconvert_base"

export TARGET_GRAPH_BUILD_ID="${BUILD_ID}"
export TARGET_GRAPH_OUT_DIR="${TARGET_OUT}"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-tag" -o "${TARGET_OUT}/sfconvert.bc" "${TARGET_OUT}/sfconvert.bc"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-trace" -o "${TARGET_OUT}/sfconvert_trace.bc" "${TARGET_OUT}/sfconvert.bc"
clang++ -g -O1 -fsanitize=address -no-pie \
    "${TARGET_OUT}/sfconvert_trace.bc" -lm \
    -Wl,--whole-archive,/usr/local/lib/libtarget_graph_trace.a,--no-whole-archive \
    -o "${TARGET_OUT}/sfconvert_inst"

echo "[BUILD][audiofile] Finished building sfconvert in ${TARGET_OUT}"
