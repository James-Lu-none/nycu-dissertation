#!/usr/bin/env bash
# Build script for recutils-1.8 (Targets: csv2rec, rec2csv, recfix)
set -euo pipefail

SRC_DIR="${1:?SRC_DIR required}"
OUT_DIR="${2:?OUT_DIR required}"
BUILD_ID="${3:?BUILD_ID required}"

BUILD_TMP=$(mktemp -d /tmp/recutils_build_XXXXXX)
trap 'rm -rf "${BUILD_TMP}"' EXIT

cd "${BUILD_TMP}"
cp -a "${SRC_DIR}/." .

export LLVM_COMPILER=clang
./configure CC=wllvm CFLAGS="-g -O1" --disable-shared --disable-nls
make -j"$(nproc)" -C lib
make -j"$(nproc)" -C libcsv
make -j"$(nproc)" -C src
make -j"$(nproc)" -C utils csv2rec rec2csv recfix

for tgt in csv2rec rec2csv recfix; do
    TARGET_OUT="${OUT_DIR}/${tgt}"
    mkdir -p "${TARGET_OUT}"
    extract-bc "utils/${tgt}"
    cp "utils/${tgt}.bc" "${TARGET_OUT}/${tgt}.bc"
    cp "utils/${tgt}" "${TARGET_OUT}/${tgt}_base"

    export TARGET_GRAPH_BUILD_ID="${BUILD_ID}"
    export TARGET_GRAPH_OUT_DIR="${TARGET_OUT}"
    opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-tag" -o "${TARGET_OUT}/${tgt}.bc" "${TARGET_OUT}/${tgt}.bc"
    opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-trace" -o "${TARGET_OUT}/${tgt}_trace.bc" "${TARGET_OUT}/${tgt}.bc"
    clang -g -O1 -fsanitize=address -no-pie \
        "${TARGET_OUT}/${tgt}_trace.bc" -lm \
        -Wl,--whole-archive,/usr/local/lib/libtarget_graph_trace.a,--no-whole-archive \
        -o "${TARGET_OUT}/${tgt}_inst"
    echo "[BUILD][recutils] Finished target ${tgt} in ${TARGET_OUT}"
done
