#!/usr/bin/env bash
# Build script for libsndfile-1.0.28 (Target: sndfile-convert)
set -euo pipefail

SRC_DIR="${1:?SRC_DIR required}"
OUT_DIR="${2:?OUT_DIR required}"
BUILD_ID="${3:?BUILD_ID required}"

TARGET_OUT="${OUT_DIR}/sndfile-convert"
mkdir -p "${TARGET_OUT}"
BUILD_TMP=$(mktemp -d /tmp/libsndfile_build_XXXXXX)
trap 'rm -rf "${BUILD_TMP}"' EXIT

cd "${BUILD_TMP}"
cp -r "${SRC_DIR}/." .

export LLVM_COMPILER=clang
ln -sf "$(command -v python3)" /usr/local/bin/python
./autogen.sh
./configure CC=wllvm CFLAGS="-g -O1" --disable-shared --disable-external-libs
make -j"$(nproc)" programs/sndfile-convert
extract-bc programs/sndfile-convert
cp programs/sndfile-convert.bc "${TARGET_OUT}/sndfile-convert.bc"
cp programs/sndfile-convert "${TARGET_OUT}/sndfile-convert_base"

export TARGET_GRAPH_BUILD_ID="${BUILD_ID}"
export TARGET_GRAPH_OUT_DIR="${TARGET_OUT}"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-tag" -o "${TARGET_OUT}/sndfile-convert.bc" "${TARGET_OUT}/sndfile-convert.bc"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-trace" -o "${TARGET_OUT}/sndfile-convert_trace.bc" "${TARGET_OUT}/sndfile-convert.bc"
clang -g -O1 -fsanitize=address -no-pie \
    "${TARGET_OUT}/sndfile-convert_trace.bc" -lm \
    -Wl,--whole-archive,/usr/local/lib/libtarget_graph_trace.a,--no-whole-archive \
    -o "${TARGET_OUT}/sndfile-convert_inst"

echo "[BUILD][libsndfile] Finished building sndfile-convert in ${TARGET_OUT}"
