#!/usr/bin/env bash
# Build script for exiv2-0.26 (Target: exiv2)
set -euo pipefail

SRC_DIR="${1:?SRC_DIR required}"
OUT_DIR="${2:?OUT_DIR required}"
BUILD_ID="${3:?BUILD_ID required}"

TARGET_OUT="${OUT_DIR}/exiv2"
mkdir -p "${TARGET_OUT}"
BUILD_TMP=$(mktemp -d /tmp/exiv2_build_XXXXXX)
trap 'rm -rf "${BUILD_TMP}"' EXIT

apt-get update -qq && apt-get install -y -qq libexpat1-dev >/dev/null

cd "${BUILD_TMP}"
cp -r "${SRC_DIR}/." .

export LLVM_COMPILER=clang
mkdir -p build_bc && cd build_bc
cmake .. \
    -DCMAKE_C_COMPILER=wllvm \
    -DCMAKE_CXX_COMPILER=wllvm++ \
    -DCMAKE_C_FLAGS="-g -O1" \
    -DCMAKE_CXX_FLAGS="-g -O1 -std=c++11" \
    -DEXIV2_ENABLE_SHARED=OFF \
    -DEXIV2_ENABLE_XMP=ON \
    -DEXIV2_ENABLE_LENSDATA=ON \
    -DEXIV2_ENABLE_BUILD_SAMPLES=ON
make -j"$(nproc)" exiv2
extract-bc bin/exiv2
cp bin/exiv2.bc "${TARGET_OUT}/exiv2.bc"
cp bin/exiv2 "${TARGET_OUT}/exiv2_base"

export TARGET_GRAPH_BUILD_ID="${BUILD_ID}"
export TARGET_GRAPH_OUT_DIR="${TARGET_OUT}"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-tag" -o "${TARGET_OUT}/exiv2.bc" "${TARGET_OUT}/exiv2.bc"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-trace" -o "${TARGET_OUT}/exiv2_trace.bc" "${TARGET_OUT}/exiv2.bc"
clang++ -g -O1 -fsanitize=address -no-pie \
    "${TARGET_OUT}/exiv2_trace.bc" /usr/lib/x86_64-linux-gnu/libexpat.a -lz -lm -lpthread \
    -Wl,--whole-archive,/usr/local/lib/libtarget_graph_trace.a,--no-whole-archive \
    -o "${TARGET_OUT}/exiv2_inst"

echo "[BUILD][exiv2] Finished building exiv2 in ${TARGET_OUT}"
