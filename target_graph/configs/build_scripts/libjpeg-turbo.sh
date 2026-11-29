#!/usr/bin/env bash
# Build script for libjpeg-turbo-1.5.90 (Targets: cjpeg, djpeg)
set -euo pipefail

SRC_DIR="${1:?SRC_DIR required}"
OUT_DIR="${2:?OUT_DIR required}"
BUILD_ID="${3:?BUILD_ID required}"

BUILD_TMP=$(mktemp -d /tmp/libjpeg_turbo_build_XXXXXX)
trap 'rm -rf "${BUILD_TMP}"' EXIT

cd "${BUILD_TMP}"
cp -r "${SRC_DIR}/." .

export LLVM_COMPILER=clang
mkdir -p build_bc && cd build_bc
cmake .. \
    -DCMAKE_C_COMPILER=wllvm \
    -DCMAKE_C_FLAGS="-g -O1" \
    -DENABLE_SHARED=OFF \
    -DWITH_SIMD=OFF
make -j"$(nproc)" cjpeg-static djpeg-static

for pair in "cjpeg-static:cjpeg" "djpeg-static:djpeg"; do
    bin="${pair%%:*}"
    tgt="${pair##*:}"
    TARGET_OUT="${OUT_DIR}/${tgt}"
    mkdir -p "${TARGET_OUT}"
    extract-bc "${bin}"
    cp "${bin}.bc" "${TARGET_OUT}/${tgt}.bc"
    cp "${bin}" "${TARGET_OUT}/${tgt}_base"

    export TARGET_GRAPH_BUILD_ID="${BUILD_ID}"
    export TARGET_GRAPH_OUT_DIR="${TARGET_OUT}"
    opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-tag" -o "${TARGET_OUT}/${tgt}.bc" "${TARGET_OUT}/${tgt}.bc"
    opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-trace" -o "${TARGET_OUT}/${tgt}_trace.bc" "${TARGET_OUT}/${tgt}.bc"
    clang -g -O1 -fsanitize=address -no-pie \
        "${TARGET_OUT}/${tgt}_trace.bc" -lm \
        -Wl,--whole-archive,/usr/local/lib/libtarget_graph_trace.a,--no-whole-archive \
        -o "${TARGET_OUT}/${tgt}_inst"
    echo "[BUILD][libjpeg-turbo] Finished target ${tgt} in ${TARGET_OUT}"
done
