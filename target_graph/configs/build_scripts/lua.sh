#!/usr/bin/env bash
# Build script for lua-5.3.5 (Target: lua)
set -euo pipefail

SRC_DIR="${1:?SRC_DIR required}"
OUT_DIR="${2:?OUT_DIR required}"
BUILD_ID="${3:?BUILD_ID required}"

TARGET_OUT="${OUT_DIR}/lua"
mkdir -p "${TARGET_OUT}"
BUILD_TMP=$(mktemp -d /tmp/lua_build_XXXXXX)
trap 'rm -rf "${BUILD_TMP}"' EXIT

cd "${BUILD_TMP}"
cp -r "${SRC_DIR}/." .

export LLVM_COMPILER=clang
make -j"$(nproc)" generic CC=wllvm MYCFLAGS="-g -O1"
extract-bc src/lua
cp src/lua.bc "${TARGET_OUT}/lua.bc"
cp src/lua "${TARGET_OUT}/lua_base"

export TARGET_GRAPH_BUILD_ID="${BUILD_ID}"
export TARGET_GRAPH_OUT_DIR="${TARGET_OUT}"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-tag" -o "${TARGET_OUT}/lua.bc" "${TARGET_OUT}/lua.bc"
opt -load-pass-plugin=/usr/local/lib/BBIdentityPass.so -passes="bb-trace" -o "${TARGET_OUT}/lua_trace.bc" "${TARGET_OUT}/lua.bc"
clang -g -O1 -fsanitize=address -no-pie \
    "${TARGET_OUT}/lua_trace.bc" -lm -ldl \
    -Wl,--whole-archive,/usr/local/lib/libtarget_graph_trace.a,--no-whole-archive \
    -o "${TARGET_OUT}/lua_inst"

echo "[BUILD][lua] Finished building lua in ${TARGET_OUT}"
