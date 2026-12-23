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

在倉庫根目錄以 Bash 執行。預設回歸只判斷已評估案例。發布判定讀取相同報告，寫入新目錄。執行結果以 `decision` 和結束碼為準，`result` 只描述有限案例。

```bash
set -euo pipefail
base=scratch/acceptance-set
truth=samples/object-authz/ground-truth.json
args=()
for run in $(jq -r '.runs[].run' "$truth"); do
  args+=(--report "$run=$base/$run")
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
