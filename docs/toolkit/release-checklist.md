# v0.1 發布檢查表

候選目標為 `v0.1.0-rc.1`。每項留下提交、執行識別碼、證據位置與覆核者。任何必要證據不完整時保留候選狀態，不建立 Stable 標籤。

## 候選版本

- [ ] 依[安全基線](security-baseline.md)完成乾淨安裝、文件檢查、Rust 工具鏈與兩種組態的測試。
- [ ] 執行 `python3 -I toolkit/tools/rtm.py --check`，核對 81 條 v0.1a、60 條 v0.1b 的程式和測試證據。另逐條記錄驗收結果。
- [ ] 完成快速測試、模型回放與完整 E1 測試，查核所有略過或未測項目。核對隔離、故障注入、重置、中止、清理及執行時間和資源量測。
- [ ] 核對[信任邊界](trust-boundaries.md)、[權限矩陣](permission-matrix.md)及[憑證生命週期](../adr/0006-credential-lifecycle.md)，未授權模型呼叫為零。
- [ ] 依[供應鏈政策](supply-chain-policy.md)重新產生證據。所有必要元件有清單、可用公告結果、來源與完整性紀錄，無未處理 Critical 或未核准 High。

## 獨立驗收與正式發布

- [ ] 由標註者以外的第二人依[樣本覆核表](../../README.md#內附樣本的驗收)核對基準答案、政策與案例，記錄覆核人與日期。
- [ ] 在確認的提交上獨立完成 v0.1a。封存七次掃描、測試授權及驗收紀錄，控制區檔案另行限制存取。
- [ ] 另取得供應商、模型、資料分級、憑證及費用授權，再驗收 v0.1b。回放紀錄只能證明回放行為。
- [ ] 以發布模式核對該次封存結果，另查核 141 條必做條文均有通過證據、無必要未評估項目。現有驗收集合仍會列出 `other_groups`，因此發布判定會受阻。
- [ ] 確認建置來源證明、產物簽章、復原方案、未決公告與例外期限。由獨立覆核者核准後再發布。

手動觸發 GitHub Actions 的 `env-tests` 並勾選 `release`，會在同一提交執行完整環境測試、重新產生七次封存結果並套用發布判定，同時要求供應鏈工作流程成功。流程沒有發布權限，不會觸發真實模型。獨立覆核與簽章仍需另外核對。

### 重用七個已封存目錄

在倉庫根目錄以 Bash 執行。預設回歸只判斷已評估案例。發布判定讀取相同報告，寫入新目錄。執行結果以 `decision` 和結束碼為準，`result` 只描述有限案例。發布判定要為每次執行給它的 `ScanManifest`（`acceptance_set.py run` 寫在 `control/`），以其鹽值導出的金鑰核對封存紀錄的鑑別碼，缺少時拒絕。

```bash
set -euo pipefail
base=scratch/acceptance-set
truth=samples/object-authz/ground-truth.json
args=()
for run in $(jq -r '.runs[].run' "$truth"); do
  args+=(--report "$run=$base/$run" --manifest "$run=$base/control/manifest-$run.json")
done
.venv/bin/python -I toolkit/tools/acceptance_run.py --mode release \
  --ground-truth "$truth" "${args[@]}" --out "$base/release"
```

### 核對群組及權限案例

完整環境測試結束後，在同一次簽出產生機器可讀索引。工具會保留規格的全部群組、必做條文、驗收條件、[案例](../../toolkit/tests/group-cases.txt)、[元件](permission-matrix.md)與日誌摘要。AG-09、AG-22 在 v0.1 沒有必做條文，保留未評估。其他群組的指定案例須全部取得成功結果。缺件或略過回傳非零。多個執行可依序傳入，重複名稱、不同版本或失敗的執行會被拒絕。

```bash
.venv/bin/python -I toolkit/tools/group_evidence.py scratch/logs/NAME.log > scratch/groups.json
.venv/bin/python -I toolkit/tests/acceptance_set.py run --mode release \
  --env-log scratch/logs/NAME.log --out scratch/release-set
```

第二個命令會重新執行七次掃描及 17 組補充控制。補充控制涵蓋 AG-09 與 AG-22 的有限案例，這兩組在必做條文索引仍無指定案例。若沿用封存結果，可改在上方 `acceptance_run.py` 命令加入一個或多個 `--env-log`。發布模式會核對執行版本，將補充案例列入 JSON 和 Markdown。日誌來自本機受信任的測試執行者，摘要用來追查變更，無法證明執行者身分。同一個未提交版本識別碼也可能對應不同檔案，發布時仍受阻。獨立逐條驗收及真實模型證據尚無自動核准管道。

### 逐條回歸證據與正式覆核

完整 E1 工作在同一簽出以 `group_evidence.py --full` 核對未過濾的測試總數、提交與日誌，封存 `requirements.json`。逐條查看 `requirements` 的範圍、群組、測試名稱、執行結果及引用位置。方法層級涵蓋方法說明及相鄰、內嵌註解。類別層級只代表相關測試集合。必做條文缺少成功的關聯測試時，完整索引檢查失敗。三個真實供應商測試不列入離線證據。

每條的 `acceptance` 均保留 `not_evaluated`。獨立驗收者須逐條核對規格條件、案例與原始證據，再另行記錄判定。正式驗收使用較小的群組案例集，其索引範圍與完整 E1 不同。

- AG-09 使用合成專案、管理區唯讀回應及網域綁定回放，涵蓋一次性驗證、授權變動、拒絕清單、逾時、公開寫入及重新導向。遠端供應商的權限、解析與專案識別仍未驗證。執行遠端驗收前須取得專用測試專案及相應授權。
- AG-21 另跑六種相對已知缺口基準線判定。輸入限於已核准且適用的紀錄，仍須獨立驗證核准、移除與發布前絕對閘門。基準答案人工覆核與 v0.1b 真實模型驗收持續缺件。

### v1.4.214 方法層級證據

完整 E1 的逐條索引要求每條必做需求都有實際成功的測試方法，僅有類別層級引用或略過均不足。獨立覆核仍須核對各條文的完整條件。AG-21 在六種比較情境之外，重放已驗證身分的核准事件、範圍與有效期限檢查、重大問題風險例外、同一提交修復與回歸後移除、重現阻擋。此處以合成帳號測試控制區判定，未接收正式專案核准，基準線也不影響發布前絕對閘門。E2 遠端實測繼續保留缺口。

## 逐條獨立覆核與基準線

完整 E1 的 requirements 產物包含 requirements.json 與 independent-review.json。先核對可信 CI 的執行、完整提交、日誌摘要與來源清單。在相同且乾淨的簽出目錄以 `.venv/bin/python -I toolkit/tools/independent_review.py requirements.json "$(git rev-parse HEAD)"` 重建待審清單。每一列包含條文、驗收條件、實作與成功的測試方法。舊判定到期或撤銷後，於腳本名稱後加 `--draft-only` 產生未判定的新清單。正式驗收一律驗簽。命令成功只代表產生清單。簽署與身分管理見[供應鏈政策](supply-chain-policy.md)。

- acceptance 使用清單的 subject，包含提交、完整 E1 索引、規格和追蹤資料。decisions 以條文編號為鍵，逐條填入 method（列出的完整方法名稱）、reason（核對依據）、limitations（證據限制）、result（passed、failed 或 not_evaluated）。證據不足時保留未評估。控制區驗簽後再產生清單。結果只涵蓋本機、回放與 E1，不解除 E2、基準答案或真實模型缺口。
- baseline 由控制區呼叫 independent_review.approve_baseline。subject 為 independent_review.digest([revision, entry, author, major])，依序為完整提交、基準線項目、提出者數字 ID、是否重大。decisions 只含該指紋對應的 approve。核准期限不得短於項目期限，重大問題另查同範圍且仍有效的風險例外。保留原始簽章及事件，依同提交修復與回歸證據移除。尚未有正式核准紀錄。

## 可信控制區重算

1. 先在隔離環境審查工具與工作流程。使用乾淨且經審查的 PR 簽出目錄、唯讀 GitHub 權限與唯讀控制檔。禁止在帶有控制權限的環境自動執行未審查 PR。CI 只提供證據和兩份空白草稿。
2. 執行 `.venv/bin/python -I toolkit/tools/release_readiness.py --pr 208 --out scratch/ready-208`，替換 PR 編號並選新目錄。工具核對主分支、提交、合併提交、最新執行與嘗試、必要工作、產物摘要、來源檔及稽核來源證明。每次下載限時 90 秒，依政策每份封存檔上限 32 MiB、解壓後 64 MiB、128 個檔案。僅允許稽核與正式驗收失敗時繼續蒐集診斷資料。
3. 檢視 release-readiness.json、release-readiness.md、release-blockers.json、advisory-dispositions.json。退出碼 2 表示證據被拒，1 表示阻擋，0 表示通過本次檢查。每次發布前重跑。失敗的 CI、缺少 PR 核准與保留範圍仍各自阻擋。離線正式驗收可在 `toolkit/tools/acceptance_run.py --mode release` 加 `--requirements`，指向同一提交的 requirements.json，仍需另行驗證 CI 來源；`release_readiness.py` 沒有這個參數。
4. 控制區的 baseline-observations.json 記錄 revision、scope、approvers、max_days、risk_approvers、proposals（逐筆 entry、author、major、revision），以及 confirmed、required_gaps、previous、current、explained 清單。fixed 與 passed 各以指紋對應完整提交。兩者對同一指紋記錄相同修復提交才移除，跨版本保留已核實的修復與回歸對照，重現即阻擋。保留歷次觀察與事件供後續比較。無已知缺口可提供空的 proposals。依《v0.1 最小範圍》，基準線（`TK-GAT-004`～`TK-GAT-006`）、E2 擁有權（`TK-ENV-010`）與多專案 Wilson 信賴區間（`TK-VAL-010`～`TK-VAL-012`）皆屬 v0.1 可延後項目：預設 `--scope v0.1` 僅忠實記錄於 `deferred_controls` 而不阻擋 v0.1 發布；需要完整跨版本閘門時改用 `--scope full` 一併納入阻擋。每筆簽章置於 baselines/摘要/，重大例外另由控制區在 exceptions/摘要.json 提供 subject、approved、approver、expires。無正式授權不得代填。

## 控制區的事前登錄與版本比對

- 核對 [Debian 安全追蹤資料](https://security-tracker.debian.org/tracker/data/json) 的來源與取得時間，在上述命令附加 `--debian-tracker 檔案路徑`。報告記錄檔案摘要、套件所屬發行版、公告狀態與版本比較。核心標頭與主機核心分開查核。控制區另核對 PostgREST 執行檔、Core 清單、連結對照與靜態庫。內聯風險及適用性仍須獨立查證。
- 量化評估限本機、回放與 E1 的單一配置。先由政策負責人確認抽樣與目標，控制區保存唯讀 confidence-plan.json。欄位為 revision（完整驗收提交）、registered（含時區時間）、owner（平台數字 ID）、reason、configuration、repeats、budget_seconds、dataset（凍結資料清單的 SHA256）、unit（project）、method（wilson95）、development（開發專案識別碼清單）、holdout（依類別分組且互斥的保留專案清單）、metrics。每個指標先登錄 target、half_width 和 minimum。依政策選擇半寬 h，最低樣本數用 Wilson 95% 在比例 0.5 的最大半寬反推，取 z² × (1/(4h²) − 1) 向上取整，z 為標準常態第 97.5 百分位。
- 評估前固定每個專案每項指標的一個抽樣單位，原始證據清單另存控制區。物件越權 object_authorization 分別登錄 detection、precision、endpoint、reproduction，無法判定 indeterminate 使用 correct_abstention。每類分別計數，不將重跑或同專案多個端點當獨立樣本。無發現不能當成精確率成功。無有效分母時保留缺口，禁止補造成功樣本或刪除失敗專案。
- 由控制區核實執行開始時間、原始觀測與分組，再保存 confidence-results.json。包含相同 revision、dataset、registration（independent_review.digest 對計畫物件計算）、started 與 observations（類別 → 專案 → 指標 → 布林結果）。計畫的登錄及控制檔最後狀態變更都必須早於首次執行。重新安裝計畫會重置時間。缺件、資料交疊、樣本不足或區間跨門檻均不能通過。這項評估不涵蓋多模型效益比較。
