#!/usr/bin/env bash
# Build script for xpdf-4.00 (Targets: pdftoppm, pdftotext)
set -euo pipefail

SRC_DIR="${1:?SRC_DIR required}"
OUT_DIR="${2:?OUT_DIR required}"
BUILD_ID="${3:?BUILD_ID required}"

BUILD_TMP=$(mktemp -d /tmp/xpdf_build_XXXXXX)
trap 'rm -rf "${BUILD_TMP}"' EXIT

apt-get update -qq && apt-get install -y -qq libfreetype6-dev libpng-dev >/dev/null

cd "${BUILD_TMP}"
cp -r "${SRC_DIR}/." .

export LLVM_COMPILER=clang
mkdir -p build_bc && cd build_bc
cmake .. \
    -DCMAKE_C_COMPILER=wllvm \
    -DCMAKE_CXX_COMPILER=wllvm++ \
    -DCMAKE_C_FLAGS="-g -O1" \
    -DCMAKE_CXX_FLAGS="-g -O1 -std=c++11" \
    -DOPI_SUPPORT=ON
make -j"$(nproc)" pdftoppm pdftotext

for tgt in pdftoppm pdftotext; do
    TARGET_OUT="${OUT_DIR}/${tgt}"
    mkdir -p "${TARGET_OUT}"
    extract-bc "xpdf/${tgt}"
    cp "xpdf/${tgt}.bc" "${TARGET_OUT}/${tgt}.bc"
    cp "xpdf/${tgt}" "${TARGET_OUT}/${tgt}_base"

    export TARGET_GRAPH_BUILD_ID="${BUILD_ID}"
    export TARGET_GRAPH_OUT_DIR="${TARGET_OUT}"
    opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-tag" -o "${TARGET_OUT}/${tgt}.bc" "${TARGET_OUT}/${tgt}.bc"
    opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-trace" -o "${TARGET_OUT}/${tgt}_trace.bc" "${TARGET_OUT}/${tgt}.bc"
    clang++ -g -O1 -fsanitize=address -no-pie \
        "${TARGET_OUT}/${tgt}_trace.bc" \
        /usr/lib/x86_64-linux-gnu/libfreetype.a /usr/lib/x86_64-linux-gnu/libpng.a \
        /usr/lib/x86_64-linux-gnu/libbrotlidec.a /usr/lib/x86_64-linux-gnu/libbrotlicommon.a -lz -lm -lpthread \
        -Wl,--whole-archive,/usr/local/lib/libtarget_graph_trace.a,--no-whole-archive \
        -o "${TARGET_OUT}/${tgt}_inst"
    echo "[BUILD][xpdf] Finished target ${tgt} in ${TARGET_OUT}"
done
