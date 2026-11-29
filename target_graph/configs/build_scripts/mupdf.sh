#!/usr/bin/env bash
# Build script for mupdf-1.12.0 (Target: mutool)
set -euo pipefail

SRC_DIR="${1:?SRC_DIR required}"
OUT_DIR="${2:?OUT_DIR required}"
BUILD_ID="${3:?BUILD_ID required}"

TARGET_OUT="${OUT_DIR}/mutool"
mkdir -p "${TARGET_OUT}"
BUILD_TMP=$(mktemp -d /tmp/mupdf_build_XXXXXX)
trap 'rm -rf "${BUILD_TMP}"' EXIT

cd "${BUILD_TMP}"
cp -r "${SRC_DIR}/." .

export LLVM_COMPILER=clang
make -j"$(nproc)" build=release HAVE_X11=no HAVE_GLUT=no HAVE_CURL=no HAVE_OBJCOPY=no CC=wllvm CXX=wllvm++ XCFLAGS="-g -O1" build/release/mutool
extract-bc build/release/mutool
cp build/release/mutool.bc "${TARGET_OUT}/mutool.bc"
cp build/release/mutool "${TARGET_OUT}/mutool_base"

export TARGET_GRAPH_BUILD_ID="${BUILD_ID}"
export TARGET_GRAPH_OUT_DIR="${TARGET_OUT}"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-tag" -o "${TARGET_OUT}/mutool.bc" "${TARGET_OUT}/mutool.bc"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-trace" -o "${TARGET_OUT}/mutool_trace.bc" "${TARGET_OUT}/mutool.bc"
clang -g -O1 -fsanitize=address -no-pie \
    "${TARGET_OUT}/mutool_trace.bc" -lm -lpthread \
    -Wl,--whole-archive,/usr/local/lib/libtarget_graph_trace.a,--no-whole-archive \
    -o "${TARGET_OUT}/mutool_inst"

echo "[BUILD][mupdf] Finished building mutool in ${TARGET_OUT}"
