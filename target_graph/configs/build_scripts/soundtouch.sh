#!/usr/bin/env bash
# Build script for soundtouch-2.0.0 (Target: soundstretch)
set -euo pipefail

SRC_DIR="${1:?SRC_DIR required}"
OUT_DIR="${2:?OUT_DIR required}"
BUILD_ID="${3:?BUILD_ID required}"

TARGET_OUT="${OUT_DIR}/soundstretch"
mkdir -p "${TARGET_OUT}"
BUILD_TMP=$(mktemp -d /tmp/soundtouch_build_XXXXXX)
trap 'rm -rf "${BUILD_TMP}"' EXIT

cd "${BUILD_TMP}"
cp -r "${SRC_DIR}/." .

export LLVM_COMPILER=clang
./bootstrap
./configure CC=wllvm CXX=wllvm++ CFLAGS="-g -O1" CXXFLAGS="-g -O1" --disable-shared
make -j"$(nproc)"
extract-bc source/SoundStretch/soundstretch
cp source/SoundStretch/soundstretch.bc "${TARGET_OUT}/soundstretch.bc"
cp source/SoundStretch/soundstretch "${TARGET_OUT}/soundstretch_base"

export TARGET_GRAPH_BUILD_ID="${BUILD_ID}"
export TARGET_GRAPH_OUT_DIR="${TARGET_OUT}"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-tag" -o "${TARGET_OUT}/soundstretch.bc" "${TARGET_OUT}/soundstretch.bc"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-trace" -o "${TARGET_OUT}/soundstretch_trace.bc" "${TARGET_OUT}/soundstretch.bc"
clang++ -g -O1 -fsanitize=address -no-pie \
    "${TARGET_OUT}/soundstretch_trace.bc" -lm \
    -Wl,--whole-archive,/usr/local/lib/libtarget_graph_trace.a,--no-whole-archive \
    -o "${TARGET_OUT}/soundstretch_inst"

echo "[BUILD][soundtouch] Finished building soundstretch in ${TARGET_OUT}"
