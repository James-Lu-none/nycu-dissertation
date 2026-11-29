#!/usr/bin/env bash
# Upstream-SVF context-insensitive backward ICFG reachability sidecar.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CASE_ID=""
TARGET_INST=""
MAX_NODES=200000
MAX_EDGES=600000
TIMEOUT_SEC=120
SVF_IMAGE="${SVF_IMAGE:-target-graph:svf-llvm14}"

usage() {
  cat >&2 <<'EOF'
Usage:
  bash scripts/svf_icfg.sh --case CASE_ID --target-inst ORIGINAL_BB:ORD \
    [--timeout-sec 120] [--max-nodes 200000] [--max-edges 600000]

This runs Andersen-resolved upstream SVF ICFG backward reachability.
CALL/RETURN edges are currently context-insensitive and not callsite-balanced.
The output is an EXPERIMENTAL_ABLATION_ONLY artifact, not a training label.
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --case) [[ $# -ge 2 ]] || usage; CASE_ID="$2"; shift 2 ;;
    --target-inst) [[ $# -ge 2 ]] || usage; TARGET_INST="$2"; shift 2 ;;
    --timeout-sec) [[ $# -ge 2 ]] || usage; TIMEOUT_SEC="$2"; shift 2 ;;
    --max-nodes) [[ $# -ge 2 ]] || usage; MAX_NODES="$2"; shift 2 ;;
    --max-edges) [[ $# -ge 2 ]] || usage; MAX_EDGES="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "Unknown argument: $1" >&2; usage ;;
  esac
done

[[ "$CASE_ID" =~ ^[A-Za-z0-9_.-]+$ ]] || usage
[[ "$TARGET_INST" =~ ^[0-9a-f]{16}:[0-9]+$ ]] || usage
for limit in "$TIMEOUT_SEC" "$MAX_NODES" "$MAX_EDGES"; do
  [[ "$limit" =~ ^[0-9]+$ && "$limit" != 0 ]] || usage
done
command -v docker >/dev/null || { echo "Missing docker" >&2; exit 1; }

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
INST_MAP="$CASE_DIR/inst_map.jsonl"
BB_MAP="$CASE_DIR/bb_map.jsonl"
[[ -s "$INST_MAP" && -s "$BB_MAP" ]] || {
  echo "Missing canonical inst_map.jsonl or bb_map.jsonl" >&2
  exit 1
}

export PYTHONPATH="$ROOT_DIR/src:${PYTHONPATH:-}"
PYTHON_BIN="${VIRTUAL_ENV:+$VIRTUAL_ENV/bin/python3}"
if [[ -z "$PYTHON_BIN" || ! -x "$PYTHON_BIN" ]]; then PYTHON_BIN=python3; fi

OUT_DIR="$CASE_DIR/icfg_backend"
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

"$PYTHON_BIN" -m target_graph.svf.icfg preflight \
  --inst-map "$INST_MAP" \
  --bb-map "$BB_MAP" \
  --target-inst "$TARGET_INST"

docker image inspect --format '{{.Id}}' "$SVF_IMAGE" \
  > "$OUT_DIR/svf_image_id.tmp.txt"
mv "$OUT_DIR/svf_image_id.tmp.txt" "$OUT_DIR/svf_image_id.txt"

docker run --rm --user "$(id -u):$(id -g)" \
  -v "$ROOT_DIR:/workspace" \
  -e "CASE_ID=$CASE_ID" -e "BC_NAME=$BC_NAME" \
  -e "TARGET_INST=$TARGET_INST" -e "MAX_NODES=$MAX_NODES" \
  -e "MAX_EDGES=$MAX_EDGES" -e "SVF_TIMEOUT_SEC=$TIMEOUT_SEC" \
  "$SVF_IMAGE" bash -c '
set -euo pipefail
out="/workspace/cases/$CASE_ID/icfg_backend"
bc="/workspace/cases/$CASE_ID/$BC_NAME"
sha256sum /usr/local/bin/targetgraph-svf-icfg | awk "{print \$1}" \
  > "$out/targetgraph_svf_icfg.tmp.sha256"
mv "$out/targetgraph_svf_icfg.tmp.sha256" "$out/targetgraph_svf_icfg.sha256"
sha256sum /opt/SVF/Release-build/svf-llvm/extapi.bc | awk "{print \$1}" \
  > "$out/extapi_bc.tmp.sha256"
mv "$out/extapi_bc.tmp.sha256" "$out/extapi_bc.sha256"
timeout --signal=TERM --kill-after=10s "$SVF_TIMEOUT_SEC" \
  targetgraph-svf-icfg \
    --input "$bc" \
    --target-inst "$TARGET_INST" \
    --extapi-bc /opt/SVF/Release-build/svf-llvm/extapi.bc \
    --max-nodes "$MAX_NODES" \
    --max-edges "$MAX_EDGES" \
    --output "$out/icfg_raw.tmp.json" \
  > "$out/icfg.stdout.log" 2> "$out/icfg.stderr.log"
test -s "$out/icfg_raw.tmp.json"
mv "$out/icfg_raw.tmp.json" "$out/icfg_raw.json"
'

"$PYTHON_BIN" -m target_graph.svf.icfg finish \
  --inst-map "$INST_MAP" \
  --bb-map "$BB_MAP" \
  --target-inst "$TARGET_INST" \
  --raw "$OUT_DIR/icfg_raw.json" \
  --source-bc "${BC_FILES[0]}" \
  --output "$OUT_DIR/icfg_slice.json"

echo "[svf-icfg] Wrote $OUT_DIR/icfg_slice.json (EXPERIMENTAL_ABLATION_ONLY)"
