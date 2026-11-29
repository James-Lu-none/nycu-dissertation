#!/usr/bin/env bash
# Experimental trace-anchor -> approved crash-sink value-flow chops.
# Dependence and context matching are implemented by upstream SVF SrcSnkDDA.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CASE_ID=""
TARGET_INST=""
LOOKBACK_EVENTS=512
MAX_ANCHORS=24
CONTEXT_LIMIT=3
MAX_OUTPUT_NODES=100000
TIMEOUT_SEC=180
SVF_IMAGE="${SVF_IMAGE:-target-graph:svf-llvm14}"

usage() {
  cat >&2 <<'EOF'
Usage:
  bash scripts/svf_chop.sh --case CASE_ID --target-inst BB:ORD
    [--lookback-events 512] [--max-anchors 24] [--context-limit 3]
    [--max-output-nodes 100000] [--timeout-sec 180]

The crash target remains fixed. Ordered trace-prefix instructions are source
hypotheses for upstream SVF SrcSnkDDA context-matched value-flow chops.
Outputs are EXPERIMENTAL_ABLATION_ONLY and are not training labels.
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --case) [[ $# -ge 2 ]] || usage; CASE_ID="$2"; shift 2 ;;
    --target-inst) [[ $# -ge 2 ]] || usage; TARGET_INST="$2"; shift 2 ;;
    --lookback-events) [[ $# -ge 2 ]] || usage; LOOKBACK_EVENTS="$2"; shift 2 ;;
    --max-anchors) [[ $# -ge 2 ]] || usage; MAX_ANCHORS="$2"; shift 2 ;;
    --context-limit) [[ $# -ge 2 ]] || usage; CONTEXT_LIMIT="$2"; shift 2 ;;
    --max-output-nodes) [[ $# -ge 2 ]] || usage; MAX_OUTPUT_NODES="$2"; shift 2 ;;
    --timeout-sec) [[ $# -ge 2 ]] || usage; TIMEOUT_SEC="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "Unknown argument: $1" >&2; usage ;;
  esac
done

[[ "$CASE_ID" =~ ^[A-Za-z0-9_.-]+$ ]] || usage
[[ "$TARGET_INST" =~ ^[0-9a-f]{16}:[0-9]+$ ]] || usage
for limit in "$LOOKBACK_EVENTS" "$MAX_ANCHORS" "$CONTEXT_LIMIT" \
             "$MAX_OUTPUT_NODES" "$TIMEOUT_SEC"; do
  [[ "$limit" =~ ^[0-9]+$ && "$limit" != 0 ]] || usage
done

CASE_DIR="$ROOT_DIR/cases/$CASE_ID"
[[ -d "$CASE_DIR" ]] || { echo "No case directory: $CASE_DIR" >&2; exit 1; }
shopt -s nullglob
BC_FILES=("$CASE_DIR"/*.bc)
shopt -u nullglob
[[ ${#BC_FILES[@]} -eq 1 ]] || {
  echo "Expected exactly one original .bc; found ${#BC_FILES[@]}" >&2
  exit 1
}
BC_NAME="$(basename "${BC_FILES[0]}")"

export PYTHONPATH="$ROOT_DIR/src:${PYTHONPATH:-}"
PYTHON_BIN="${VIRTUAL_ENV:+$VIRTUAL_ENV/bin/python3}"
if [[ -z "$PYTHON_BIN" || ! -x "$PYTHON_BIN" ]]; then PYTHON_BIN=python3; fi

OUT_DIR="$CASE_DIR/svf_chop_backend"
if [[ -d "$OUT_DIR" ]]; then
  shopt -s nullglob dotglob
  EXISTING_OUTPUTS=("$OUT_DIR"/*)
  shopt -u nullglob dotglob
  if [[ ${#EXISTING_OUTPUTS[@]} -ne 0 ]]; then
    echo "Refusing to overwrite existing evidence in $OUT_DIR" >&2
    exit 1
  fi
fi
mkdir -p "$OUT_DIR"

SOURCE_INSTS="$($PYTHON_BIN -m target_graph.svf.chop discover \
  --case-dir "$CASE_DIR" \
  --target-inst "$TARGET_INST" \
  --lookback-events "$LOOKBACK_EVENTS" \
  --max-anchors "$MAX_ANCHORS" \
  --output "$OUT_DIR/anchors.json")"
[[ -n "$SOURCE_INSTS" ]] || { echo "No source anchors discovered" >&2; exit 1; }

docker image inspect --format '{{.Id}}' "$SVF_IMAGE" \
  > "$OUT_DIR/svf_image_id.tmp.txt"
mv "$OUT_DIR/svf_image_id.tmp.txt" "$OUT_DIR/svf_image_id.txt"

docker run --rm --user "$(id -u):$(id -g)" \
  -v "$ROOT_DIR:/workspace" \
  -e "CASE_ID=$CASE_ID" -e "BC_NAME=$BC_NAME" \
  -e "TARGET_INST=$TARGET_INST" -e "SOURCE_INSTS=$SOURCE_INSTS" \
  -e "CONTEXT_LIMIT=$CONTEXT_LIMIT" \
  -e "MAX_OUTPUT_NODES=$MAX_OUTPUT_NODES" \
  -e "SVF_TIMEOUT_SEC=$TIMEOUT_SEC" \
  "$SVF_IMAGE" bash -c '
set -euo pipefail
ulimit -c 0
out="/workspace/cases/$CASE_ID/svf_chop_backend"
bc="/workspace/cases/$CASE_ID/$BC_NAME"
sha256sum /usr/local/bin/targetgraph-svf-chop | awk "{print \$1}" \
  > "$out/targetgraph_svf_chop.tmp.sha256"
mv "$out/targetgraph_svf_chop.tmp.sha256" "$out/targetgraph_svf_chop.sha256"
sha256sum /opt/SVF/Release-build/svf-llvm/extapi.bc | awk "{print \$1}" \
  > "$out/extapi_bc.tmp.sha256"
mv "$out/extapi_bc.tmp.sha256" "$out/extapi_bc.sha256"
timeout --signal=TERM --kill-after=10s "$SVF_TIMEOUT_SEC" \
  targetgraph-svf-chop \
    --input "$bc" \
    --source-inst "$SOURCE_INSTS" \
    --target-inst "$TARGET_INST" \
    --context-limit "$CONTEXT_LIMIT" \
    --max-output-nodes "$MAX_OUTPUT_NODES" \
    --extapi-bc /opt/SVF/Release-build/svf-llvm/extapi.bc \
    --output "$out/chop_raw.tmp.json" \
  > "$out/chop.stdout.log" 2> "$out/chop.stderr.log"
test -s "$out/chop_raw.tmp.json"
mv "$out/chop_raw.tmp.json" "$out/chop_raw.json"
'

"$PYTHON_BIN" -m target_graph.svf.chop finish \
  --case-dir "$CASE_DIR" \
  --anchors "$OUT_DIR/anchors.json" \
  --raw "$OUT_DIR/chop_raw.json" \
  --output "$OUT_DIR/svf_chops.json"

echo "[svf-chop] Wrote $OUT_DIR/svf_chops.json (EXPERIMENTAL_ABLATION_ONLY)"
