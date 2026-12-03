#!/usr/bin/env bash
# Build script for jasper-2.x (CMake, Target: imginfo)
set -euo pipefail

SRC_DIR="${1:?SRC_DIR required}"
OUT_DIR="${2:?OUT_DIR required}"
BUILD_ID="${3:?BUILD_ID required}"

TARGET_OUT="${OUT_DIR}/imginfo"
mkdir -p "${TARGET_OUT}"
BUILD_TMP=$(mktemp -d /tmp/jasper_cmake_build_XXXXXX)
trap 'rm -rf "${BUILD_TMP}"' EXIT

mkdir -p "${BUILD_TMP}/build"
cd "${BUILD_TMP}/build"

export LLVM_COMPILER=clang
cmake "${SRC_DIR}" \
  -DCMAKE_C_COMPILER=wllvm \
  -DCMAKE_C_FLAGS="-g -O1" \
  -DJAS_ENABLE_SHARED=OFF \
  -DJAS_ENABLE_DOC=OFF \
  -DJAS_ENABLE_OPENGL=OFF \
  -DALLOW_IN_SOURCE_BUILD=ON
make -j"$(nproc)" imginfo

BIN_PATH=$(find . -name imginfo -type f -executable | head -n 1)
extract-bc "${BIN_PATH}"
cp "${BIN_PATH}.bc" "${TARGET_OUT}/imginfo.bc"
cp "${BIN_PATH}" "${TARGET_OUT}/imginfo_base"

export TARGET_GRAPH_BUILD_ID="${BUILD_ID}"
export TARGET_GRAPH_OUT_DIR="${TARGET_OUT}"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-tag" -o "${TARGET_OUT}/imginfo.bc" "${TARGET_OUT}/imginfo.bc"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-trace" -o "${TARGET_OUT}/imginfo_trace.bc" "${TARGET_OUT}/imginfo.bc"
clang -g -O1 -fsanitize=address -no-pie \
    "${TARGET_OUT}/imginfo_trace.bc" -lm \
    -Wl,--whole-archive,/usr/local/lib/libtarget_graph_trace.a,--no-whole-archive \
    -o "${TARGET_OUT}/imginfo_inst"

echo "[BUILD][jasper-cmake] Finished building imginfo in ${TARGET_OUT}"
