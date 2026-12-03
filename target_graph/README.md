# Target-Conditioned Program Graph (`target_graph`)

本目錄為**以目標點為條件的程式圖分析與漏洞相關性學習框架（Target-Conditioned Program Graph）**。核心目標是針對 C/C++ 開源專案中的已知漏洞／崩潰位置（Target Site），整合 **LLVM IR 靜態多關係圖**、**SVF 靜態價值流／控制流切片**、**PoC 動態基本塊（Basic Block）追蹤** 與 **修補版（Patched Version）雙版本對照**，自動建構可驗證的弱監督資料集，並提供給 **Code Transformer (Qwen) + R-GCN / PU Learning** 模型訓練或其他應用

---

## 核心架構與處理流程

整體資料建構與驗證流程對應 [scripts/run_all.sh](scripts/run_all.sh)：

1. **Docker 工具鏈建置（LLVM 14 + SVF-2.9）**
   - `target-graph:llvm14`（[docker/llvm-build/Dockerfile](docker/llvm-build/Dockerfile)）：編譯 `BBIdentityPass.so`（New Pass Manager 插件，提供 `bb-tag` 與 `bb-trace`）與 `libtarget_graph_trace.{a,so}`。
   - `target-graph:svf-llvm14`（[docker/svf-llvm14/Dockerfile](docker/svf-llvm14/Dockerfile)）：以鎖定版本的 SVF-2.9 (`0e56bc0`) 編譯 `targetgraph-svf`（SVFG 反向價值流切片）、`targetgraph-svf-icfg`（Inter-procedural ICFG 反向可達性）與 `targetgraph-svf-chop`（`SrcSnkDDA` 上下文匹配切片）。
   - `target-graph:dg-llvm14`（[docker/dg-llvm14/Dockerfile](docker/dg-llvm14/Dockerfile)）：實驗性質的 DG 相依切片後端（`targetgraph-dg-chop`）。

2. **原始碼取得與 bitcode 插樁編譯**
   - [scripts/fetch_sources.py](scripts/fetch_sources.py) 依 [configs/projects/sources.yaml](configs/projects/sources.yaml)（或修補版 [configs/projects/patched_sources.yaml](configs/projects/patched_sources.yaml)）下載並驗證上游原始碼至 `sources_pool/`。
   - [scripts/build_sources.py](scripts/build_sources.py) 透過 `wllvm` 與 `configs/build_scripts/*.sh` 編譯出 `<bin>.bc`，並執行：
     - `-passes="bb-tag"`：為每顆 Basic Block 與 Instruction 寫入唯一識別 metadata，輸出 `bb_map.jsonl`、`inst_map.jsonl`（含 `file` / `line`）與 `pass_summary.json` 至 `build_artifacts/<source_id>/<binary>/`。
     - `-passes="bb-trace"`：插入執行期 BB 追蹤呼叫並連結 ASan，產出 `<bin>_inst`。

3. **案例實例化與動態 PoC 追蹤**
   - [scripts/materialize_cases.py](scripts/materialize_cases.py)：依 benchmark YAML 將對應的 `src/`、`*.bc`、`*_inst`、`bb_map.jsonl`、`inst_map.jsonl` 與 PoC 整理至 `cases/<case_id>/`。
   - [scripts/run_trace.py](scripts/run_trace.py)：在 `target-graph:llvm14` 中執行 `<bin>_inst` 觸發 PoC，比對 ASan 崩潰類型與 Oracle 堆疊位置，輸出 `trace_crash.txt`、`crash_stderr.txt`、`trace_run.json` 與 `trace_bbs.json`。

4. **SVF 靜態切片與品質稽核（Weak Label 產生）**
   - [scripts/evaluate_svf.py](scripts/evaluate_svf.py) / [scripts/svf_slice.sh](scripts/svf_slice.sh)：執行 `targetgraph-svf` 進行以 `canonical_target_inst` 為起點的反向 SVFG 切片，輸出至 `cases/<case_id>/svf_backend/` 與 `reports/svf_backend_evaluation/`。
   - [scripts/audit_and_label.py](scripts/audit_and_label.py)：驗證來源雜訊、ASan Oracle 命中與切片選擇性，通過者產出 `svf_weak_labels.json`（區分 `HIGH` / `MEDIUM` / `LOW` confidence tier）與總表 `reports/weak_labels_audit/audit_summary.json`。

5. **修補版（Patched Version）雙版本對照**
   - [scripts/evaluate_patched.py](scripts/evaluate_patched.py)：使用修補版建置產物執行相同 PoC，透過 `verify_poc_reproducibility` 驗證是否不再崩潰（`verified_bug` vs `patch_still_crashes`），並記錄修補版的 `cases/<case_id>/patched/trace_bbs.json` 與總表 `reports/patched_evaluation/patched_summary.{json,csv}`。

6. **Ablation 研究與模型管線**
   - 消融切片腳本：[scripts/svf_icfg.sh](scripts/svf_icfg.sh)（跨函式反向 ICFG）、[scripts/svf_chop.sh](scripts/svf_chop.sh)（SVF `SrcSnkDDA`）、[scripts/dg_chop.sh](scripts/dg_chop.sh)（DG）。
   - 圖建構、特徵抽取與模型訓練模組位於 `src/target_graph/`，包含節點語意嵌入（`embeddings/qwen.py`）、PyG 圖載入（`graphs/loader.py`）、Target-Conditioned R-GCN（`models/rgcn.py`）、`NonNegativePULoss`（`models/losses.py`）與 AFLGo 距離縮放（`analysis/aflgo_scaler.py`）。

---

## 目錄結構

```text
target_graph/
├── configs/
│   ├── build_scripts/          # 各開源專案的 wllvm + BBIdentityPass 建置腳本
│   ├── poc/                    # 各案例的 PoC 檔案與來源紀錄 (info.json)
│   └── projects/
│       ├── sources.yaml                # 漏洞版上游專案定義
│       ├── patched_sources.yaml        # 修補版上游專案定義與版本對應
│       ├── benchmark_30_cases.yaml     # 30 案例基準設定
│       └── benchmark_100_cases.yaml    # 100 案例擴充設定（21 個專案、29 個二進位檔）
├── docker/
│   ├── llvm-build/             # target-graph:llvm14 (LLVM 14 + Pass + Trace Runtime)
│   ├── svf-llvm14/             # target-graph:svf-llvm14 (SVF-2.9 + targetgraph-svf*)
│   ├── dg-llvm14/              # target-graph:dg-llvm14 (實驗性 DG 後端)
│   └── gpu/                    # GPU 訓練環境 Dockerfile
├── scripts/                    # 資料管線、追蹤、SVF/ICFG/Chop/DG 評估與訓練腳本
├── src/target_graph/           # 核心 Python 套件與 C++ Pass / SVF 後端原始碼
│   ├── analysis/               # 執行距離與 AFLGo scaler
│   ├── embeddings/             # Qwen Embedding 抽取與快取
│   ├── graphs/                 # 圖 Schema、關係定義與 PyG Loader
│   ├── labels/                 # 切片分區與弱監督標籤品質檢查
│   ├── llvm/                   # BBIdentityPass, trace_runtime 與位址映射
│   ├── models/                 # Target-Conditioned R-GCN 與 nnPU / Pairwise Loss
│   ├── pipelines/              # 標籤稽核管線
│   ├── svf/                    # SVF C++ 後端與驗證模組
│   ├── tracing/                # Sanitizer 解析、Symbolizer 與雙版本重現性驗證
│   └── training/               # Dataset、Metrics 與 Trainer CLI
├── sources_pool/ & sources/    # 下載解壓的專案原始碼與符號連結
├── build_artifacts/            # 編譯產物 (<bin>.bc, *_inst, bb_map.jsonl, inst_map.jsonl)
├── cases/                      # 實例化後的每案例工作目錄（含 trace, svf_backend, patched）
├── reports/                    # SVF 評估、Weak Label 稽核與修補版驗證總表
├── tests/                      # 單元與整合測試
└── third_party/                # SVF-2.9 與 DG 原始碼子模組
```

---

## 目前 Benchmark 資料現況（100 案例）

依 [configs/projects/benchmark_100_cases.yaml](configs/projects/benchmark_100_cases.yaml)（涵蓋 `audiofile`, `bento4`, `binutils`, `cJSON`, `exiv2`, `faad2`, `imageworsener`, `jasper`, `jhead`, `lame`, `libjpeg-turbo`, `libming`, `libsixel`, `libtiff`, `libxml2`, `lrzip`, `lua`, `matio`, `recutils`, `xpdf`, `zziplib` 等 **21 個專案、29 個目標二進位檔**）：

- **動態 PoC 追蹤 (`run_trace.py`)**：92 / 100 通過 ASan Oracle 驗證（其中擴充的 70 個新案例為 70 / 70 全數通過）。
- **SVF 弱監督稽核 (`audit_and_label.py`)**：63 / 100 通過（13 個 `HIGH_CONFIDENCE_WEAK_POSITIVE`、36 個 `MEDIUM_CONFIDENCE_WEAK_POSITIVE`、14 個 `LOW_CONFIDENCE_CANDIDATE`）。
- **修補版雙版本驗證 (`evaluate_patched.py`)**：61 / 100 案例確認為 `verified_bug`（漏洞版崩潰、修補版不崩潰）；其中 **50 個案例（橫跨 14 個專案）** 同時滿足「漏洞版通過 SVF 稽核 (`PASSED`) + 修補版 `verified_bug`」的完整配對條件。

---

## 常用指令

```bash
# 1. 一鍵重建 Docker 映像與基準資料管線
bash scripts/run_all.sh

# 2. 針對 100 案例執行資料實例化、動態追蹤、SVF 切片與品質稽核
python3 scripts/materialize_cases.py --config configs/projects/benchmark_100_cases.yaml
python3 scripts/run_trace.py --jobs 6 --config configs/projects/benchmark_100_cases.yaml
python3 scripts/evaluate_svf.py --jobs 4 --config configs/projects/benchmark_100_cases.yaml
python3 scripts/audit_and_label.py --config configs/projects/benchmark_100_cases.yaml

# 3. 執行修補版 (Patched Version) 下載、編譯與雙版本 PoC 驗證
python3 scripts/fetch_sources.py --sources-yaml configs/projects/patched_sources.yaml
python3 scripts/build_sources.py --sources-yaml configs/projects/patched_sources.yaml
python3 scripts/evaluate_patched.py --jobs 6

# 4. 單案例消融後端（SVFG / Inter-proc ICFG / SVF SrcSnkDDA Chop / DG Chop）
bash scripts/svf_slice.sh --case <CASE_ID> --target-inst <BB_ID:ORD>
bash scripts/svf_icfg.sh  --case <CASE_ID> --target-inst <BB_ID:ORD>
bash scripts/svf_chop.sh  --case <CASE_ID> --target-inst <BB_ID:ORD>
```
