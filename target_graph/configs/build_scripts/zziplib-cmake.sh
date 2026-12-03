#!/usr/bin/env bash
# Build script for zziplib-0.13.72+ (CMake, Target: unzzipcat-mem)
set -euo pipefail

SRC_DIR="${1:?SRC_DIR required}"
OUT_DIR="${2:?OUT_DIR required}"
BUILD_ID="${3:?BUILD_ID required}"

TARGET_OUT="${OUT_DIR}/unzzipcat-mem"
mkdir -p "${TARGET_OUT}"
BUILD_TMP=$(mktemp -d /tmp/zziplib_cmake_build_XXXXXX)
trap 'rm -rf "${BUILD_TMP}"' EXIT

mkdir -p "${BUILD_TMP}/build"
cd "${BUILD_TMP}/build"

export LLVM_COMPILER=clang
cmake "${SRC_DIR}" \
  -DCMAKE_C_COMPILER=wllvm \
  -DCMAKE_C_FLAGS="-g -O1" \
  -DBUILD_SHARED_LIBS=OFF \
  -DZZIPSDL=OFF \
  -DZZIPDOCS=OFF \
  -DZZIPTEST=OFF \
  -DZZIPBINS=ON
make -j"$(nproc)"

BIN_PATH=$(find . \( -name unzzipcat-mem -o -name unzzip-mem \) -type f -executable | head -n 1)
extract-bc "${BIN_PATH}"
cp "${BIN_PATH}.bc" "${TARGET_OUT}/unzzipcat-mem.bc"
cp "${BIN_PATH}" "${TARGET_OUT}/unzzipcat-mem_base"

export TARGET_GRAPH_BUILD_ID="${BUILD_ID}"
export TARGET_GRAPH_OUT_DIR="${TARGET_OUT}"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-tag" -o "${TARGET_OUT}/unzzipcat-mem.bc" "${TARGET_OUT}/unzzipcat-mem.bc"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-trace" -o "${TARGET_OUT}/unzzipcat-mem_trace.bc" "${TARGET_OUT}/unzzipcat-mem.bc"
clang -g -O1 -fsanitize=address -no-pie \
    "${TARGET_OUT}/unzzipcat-mem_trace.bc" -lz -lm \
    -Wl,--whole-archive,/usr/local/lib/libtarget_graph_trace.a,--no-whole-archive \
    -o "${TARGET_OUT}/unzzipcat-mem_inst"

echo "[BUILD][zziplib-cmake] Finished building unzzipcat-mem in ${TARGET_OUT}"
