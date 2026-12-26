# 測試工具包設計文件

本目錄是「多代理 AI 輔助程式開發測試工具包」的設計文件組合；原型程式在 repo 根目錄的 `toolkit/`，受測樣本在 `samples/`。術語以 repo 根目錄的 [`GLOSSARY.md`](../../GLOSSARY.md) 為準；拆分決定見 [`docs/adr/0001-split-architecture-document.md`](../adr/0001-split-architecture-document.md)，實作語言見 [`docs/adr/0002-implementation-languages-python-rust.md`](../adr/0002-implementation-languages-python-rust.md)，Python 與 Rust 的銜接方式見 [`docs/adr/0003-python-rust-json-stdio-boundary.md`](../adr/0003-python-rust-json-stdio-boundary.md)；先驗證元件再使用、回歸與發布分開判定、憑證依用途分離分別見 [`0004`](../adr/0004-supply-chain-verification.md)、[`0005`](../adr/0005-release-acceptance.md) 與 [`0006`](../adr/0006-credential-lifecycle.md)。

## 閱讀順序

要查原型目前能做什麼，先看[執行與驗收邊界](../../README.md#執行與驗收邊界)，再看[規格第 3 章](spec.md#定義主流程)。第一張圖是跨版本目標，後兩張圖對照原型的執行順序與部署位置。[有界回饋圖](spec.md#定義有界回饋流程)說明選用的跨輪處理。要從條文找實作與測試，查[需求追蹤矩陣](v0.1-rtm.md)。

## 四份文件

| 文件 | 用途 | 放什麼 | 不放什麼 |
| :--- | :--- | :--- | :--- |
| [`spec.md`](spec.md) 規格 | 規範性條文 | 有 `TK-` 編號的條文、定義（狀態、資料物件、欄位表）、驗收群組、追溯表 | 研究證據、設計理由超過三句的說明 |
| [`design-notes.md`](design-notes.md) 設計說明 | 為什麼這樣設計 | 研究證據、設計取捨、模型候選與查證狀態、技術棧與里程碑、已知限制、參考資料 [R] | 規範性條文 |
| [`review-log.md`](review-log.md) 審查處置紀錄 | 審查與修訂歷史 | 審查輸入 [S]、審查意見與裁定、修訂紀錄、取消的宣稱、舊版章節對照、尚待查證的事實 | — |
| [`v0.1-scope.md`](v0.1-scope.md) 《v0.1 最小範圍》 | 原型 v0.1 做什麼 | 依規格條文 v0.1 欄位整理的一頁清單 | 條文內容（只引用編號） |

本目錄另有操作文件，不帶共用版本號，條文仍以規格為準：

| 文件 | 用途 |
| :--- | :--- |
| [`v0.1-rtm.md`](v0.1-rtm.md) | 需求追蹤矩陣，由 `toolkit/tools/rtm.py` 產生 |
| [`security-baseline.md`](security-baseline.md) | v0.1 安全基線的操作索引：安裝、啟動、執行與清理各階段的證據 |
| [`trust-boundaries.md`](trust-boundaries.md) | 信任邊界與須隨報告交付的部署限制 |
| [`permission-matrix.md`](permission-matrix.md) | 各元件允許的用途與憑證 |
| [`supply-chain-policy.md`](supply-chain-policy.md) | 供應鏈證據的取得、判讀與回復 |
| [`image-advisories.md`](image-advisories.md) | E1 映像的公告核對紀錄 |
| [`compiler-review.tsv`](compiler-review.tsv) | PostgREST 編譯環境公告的逐筆核對表，由 `toolkit/tools/compiler_review.py` 重算 |
| [`release-checklist.md`](release-checklist.md) | v0.1 發布候選的逐項證據檢查表 |

`tools/build.py` 依 `spec.md` 的條文區塊與 `tools/groups.json` 產生驗收群組表、附錄 A 與 `v0.1-scope.md`（見下方檢查清單第 3、4 步）。

v1.3.6 以前的單一文件 `docs/research/vibe-coding-multiagent-testing-toolkit-architecture-v1.3.md` 已凍結，不再更新；舊審查意見引用的章節號以該檔為準。

## 每輪修訂的檢查清單

1. 執行 `python3 -I docs/toolkit/tools/build.py --bump v<新版本>`：一次更新四份文件檔頭的版本號與修訂日期（預設為今天的臺灣時間，可用 `--date YYYY-MM-DD` 指定）及規格第 0.4 節的版本句，並重新產生第 3 步的產生結果。新版本須比目前版本新；文件未通過檢查時不升版。加 `--note "改了什麼"` 時，同時把新版本那一列（版本、日期、說明）接在 `review-log.md` 第 4 章的最後，說明須是一行、不得為空，新版本已有那一列時拒絕；沒有 `--note` 就不寫那一列，要自己補（升版後指令會提醒）。所有模式預設處理腳本所在的倉庫，`--repo 路徑` 可改指向另一個倉庫（例如複本或暫存倉庫）。
2. 新條文接續該領域的最後一個編號；在 `review-log.md` 第 4 章加一列修訂紀錄。
3. 改完條文後執行 `python3 -I docs/toolkit/tools/build.py`，自動產生規格的驗收群組表（第 14 章）、附錄 A 追溯表與 `v0.1-scope.md`；不要手動編輯這三處。工具同時執行下方「自動檢查」的全部檢查。
4. 新條文的驗收群組預設依領域決定；要改歸其他群組，或新增群組、新增領域，編輯 `tools/groups.json` 後再執行第 3 步。
5. 新參考資料接續 [R] 編號，寫進 `design-notes.md` 第 7 章。
6. 依 repo 根目錄的 [`CODING_STANDARDS.md`](../../CODING_STANDARDS.md) 審查本輪 diff。
7. `python3 -I docs/toolkit/tools/build.py --check` 結束碼為 0，且 `CODING_STANDARDS.md` 每條規則都有結論，才提交。

需求追蹤矩陣另以 `python3 -I toolkit/tools/rtm.py --check` 核對。引用有變動時執行 `python3 -I toolkit/tools/rtm.py --out docs/toolkit/v0.1-rtm.md`，一併提交矩陣與升版紀錄。

## 版本規則

- 四份文件共用一個版本號，寫在每份文件的檔頭。
- 改動 `docs/toolkit/`（含本檔與 `tools/`）、`GLOSSARY.md`、`docs/adr/`、`CODING_STANDARDS.md` 、代理指示檔（`AGENTS.md`、`docs/agents/`、`.claude/agents/`）或 CI 與提交前檢查的設定（`.github/workflows/`、`.github/dependabot.yml`、`.github/supply-exceptions.toml`、`.githooks/`）與它們執行的檢查工具（`toolkit/tools/check_docker_engine.py`、`toolkit/tools/check_rust_toolchain.py`、`toolkit/tools/fetch-supabase-cli.sh`、`toolkit/tools/pull_build_images.py`、`toolkit/tools/install.sh`、`toolkit/tools/rtm.py`、`toolkit/tools/supply-chain.sh`、`toolkit/tools/supply_chain.py`、`toolkit/tools/synthetic-fixtures.sha256`、`toolkit/tools/env_tests.py`、`toolkit/tools/group_evidence.py`、`toolkit/tools/independent_review.py`、`toolkit/tests/group-cases.txt`、`toolkit/tests/acceptance_set.py`、`toolkit/tools/candidate.py`、`toolkit/tools/rebuild_services.py`、`toolkit/tests/release_groups.py`、`toolkit/tools/supply_chain_evidence.py`）時，四份文件一起升版；沒改內容的文件只改檔頭版本號與修訂日期。`toolkit/`、`samples/` 與 `rust/` 的其他程式改動不升版。CI 與提交前檢查的設定定義檢查本身，它們執行的檢查工具決定檢查的結果，和 `tools/` 的檢查工具一樣，改動要留修訂紀錄。CI 以目錄找到的測試（`toolkit/tests/`）不在此列。直接由工作流程執行的 `acceptance_set.py` 依檢查工具規則處理。
- 結構性變更（拆分、重新分章）升第二位數；一般修訂升第三位數。
- 修訂紀錄只記在 `review-log.md` 第 4 章，寫明改了哪幾份。

## 條文規則

- **編號**：`TK-<領域>-<三位數字>`；一經發出不重用。刪除時標「已廢止」並保留；拆分時用新編號並記錄來源編號；編號與章節號無關。
- **用語**：須／不得／宜／可，定義見 `spec.md` 第 0.1 節。「須」「不得」必有驗收方式；「宜」有編號但不列入 v0.1 必做。
- **v0.1 階段**：必做條文標明由 v0.1a（不呼叫模型的流程）或 v0.1b（單模型審查）驗收，定義見 `spec.md` 第 0.3 節；驗收需要模型或模型審查區才能完成的條文歸 v0.1b。
- **粒度**：一條條文對應一個可獨立驗收的要求；判斷標準是能不能寫出一個獨立的驗收測試。
- **格式**：

  ```markdown
  #### TK-SBX-001 不可信程式不得掛載宿主機控制通訊端
  - **等級**：不得
  - **條文**：……
  - **驗收**：……
  - **v0.1**：必做（v0.1a）／必做（v0.1b）／可延後／不適用
  - **理由**：設計說明 §3.N
  - **來源**：v1.3.6 §x.y（改寫者註明「改寫」）；v1.4.0 以後新增的條文寫「v1.4.x 新增」
  ```

- 條文後可附「說明（非規範性）」引用區塊，只解釋，不新增要求。
- 定義類內容不給編號，用「定義：〇〇」小節，條文以〈定義：〇〇〉引用。
- 參考資料只在 `design-notes.md` 第 7 章維護一份，保留 [R] 編號，接續編號不重排；規格引用時沿用同一編號。

## 自動檢查

`python3 -I docs/toolkit/tools/build.py --check` 是這組文件的檢查指令，出錯時以結束碼 2 停止，產生結果過期時以結束碼 1 停止；有任何錯誤時不寫入任何檔案；錯誤的回報方式見 `tools/build.py` 開頭說明。不認得的參數、多餘的參數、同時給兩種模式，或給了別種模式的選項，一律以結束碼 2 停止，不讀也不寫任何檔案（拼錯的 `--check` 不會變成會寫檔的預設模式）。在 git 複本中只讀取版本控制追蹤的檔案（已 `git add` 的新檔算，未追蹤的草稿與被忽略的目錄不算），內容取自工作目錄；不是 git 複本的目錄則讀取全部檔案，但略過 `.git`、`__pycache__`、`.venv`、`scratch`、`.agents`。它檢查：

- 條文區塊：欄位齊全且不空白、等級與 v0.1 值合法、選填的 v0.2 欄位只出現在 v0.1 為「可延後」的條文且緊接在 v0.1 之後（值為「必做」或「部分必做（做到哪裡）」）、「須」「不得」條文的驗收不是「—」、編號不重複也不跳號。
- 引用：規格與其他文件（設計說明、審查處置紀錄、本檔、`GLOSSARY.md`、ADR、研究筆記）中的 `TK-` 引用都指向存在的條文；這些文件、`docs/agents/` 與 `toolkit/` 的程式和 schema 中的〈定義：〇〇〉引用，都有對應的「定義：〇〇」小節（`samples/` 不檢查）；[R] 參考資料在設計說明中只定義一次、編號從 1 連續，各文件引用的 [R] 都有定義。
- 版本：四份文件的檔頭版本一致，且與規格第 0.4 節的版本句相同。
- 換行：文件、工具、ADR、研究筆記、設定檔、根目錄的 `README.md`、`.claude/agents/*.md` 與 `toolkit/tools/*.sh` 都是 LF。repo 根目錄的 `.gitattributes`（`* text=auto eol=lf`）讓 Git 在 checkout 時也保持 LF。
- Rust crate：每個 crate 的根檔（`rust/<crate>/src/main.rs` 或 `lib.rs`）宣告 `#![forbid(unsafe_code)]`（ADR-0003）。
- 工作流程的 action：`.github/workflows/` 與本倉庫自己的 action（`.github/actions/` 下的 `action.yml`、`action.yaml`）中每個 `uses:` 以 40 位提交雜湊固定（`TK-SUP-002`）；本倉庫內的 action（`./` 開頭）與容器映像（`docker://`）不在此限。YAML 允許的寫法都算：區塊或流式對應（`- uses:`、`{uses: …}`、`{name: a, uses: …}`）、加引號的鍵、冒號前有空格。值不寫在同一行（`|`、`>`）或沒有值時無法核對，同樣不通過；引號內的文字看起來像這個鍵時也當成鍵，寧可誤報。
- CI 執行的檢查工具：工作流程與提交前 hook 指名執行的本倉庫腳本（`toolkit/`、`docs/`、`samples/`、`rust/`、`scripts/` 下的 `.py` 與 `.sh`），都須在版本規則的路徑中（`ci-tool-unversioned`）。
- 產生結果：驗收群組表、附錄 A 與 `v0.1-scope.md` 與條文一致。

`--check` 之外另有版本規則的檢查（`check_revision`）：一個提交若改動上方「版本規則」列的路徑，就必須升版，也就是共用版本號比上一代新，**而且** `review-log.md` 第 4 章有新版本的那一列；只改版本與日期的升版提交本身也通過。沒有上一代的根提交與合併提交不檢查，沒有其他例外，改一個錯字也要升版。失敗時結束碼為 2，列出提交、被改動的路徑與未變的版本，並提示 `build.py --bump` 與補修訂紀錄。路徑清單只寫在 `build.py` 的 `VERSIONED_PATHS`，測試確認它與上方版本規則那一句一致。兩種模式：

- `build.py --check-staged`：給提交前 hook 用，檢查的是暫存區，也就是這次提交的內容，不是工作目錄。它對暫存區的文件執行上面「自動檢查」的全部檢查，產生結果在暫存區中過期時也失敗（結束碼 2，`staged-stale`）；再以暫存區對 `HEAD` 檢查版本規則。重新產生了 `v0.1-scope.md` 卻只 `git add` 了 `spec.md` 的提交因此會被擋下。
- `build.py --check-commits BASE [--fallback REF]`：`BASE..HEAD` 內每個非合併提交，各與它的第一個上一代比較，給 CI 用；逐一檢查是因為連續兩個提交各自漏升版時，整段的總差異看不出來。`BASE` 是空的、全零或找不到時改用 `HEAD` 與 `REF` 的共同祖先；仍決定不了基準就失敗，不會靜默通過。退回後範圍仍為空（推送的就是預設分支本身，例如第一次推送，或強制推送後找不到舊前端）時，只檢查 `HEAD` 這一個提交；強制推送一次帶入多個新提交又找不到舊基準時，其餘提交看不到，這是已知的限制。

兩道防線都執行「自動檢查」與上述版本規則的檢查：

- **提交前 hook**：`.githooks/pre-commit`。每個複本執行一次 `git config core.hooksPath .githooks` 後啟用。還沒啟用時，`--check` 會在標準錯誤多印一行 `warning: core.hooksPath is not .githooks; …`（結束碼與標準輸出不變；持續整合與不是 git 複本的目錄不印），提醒這個複本的提交前檢查沒有在跑；工具不會替你啟用，那是複本的設定。hook 只執行 `build.py --check-staged`：工作目錄裡還沒暫存的修改不影響它，也不會被它當成已提交。`--check` 檢查的是工作目錄，不是暫存區，適合編輯時自己執行；提交的內容由 `--check-staged` 檢查。
- **CI**：`.github/workflows/docs-check.yml`，在推送到 `main` 與每個 PR 執行 `--check` 與 `--check-commits`（取完整歷史），並先跑工具本身的測試。推送到 `main` 時從那次推送之前的提交算起，所以每次推送各自執行，不會被較新的推送取代；同一個 PR 的新推送則取消舊的執行，新的那次仍從 PR 的基準算起。直接推 `main` 時 CI 是事後警報；事前攔截靠 hook。

工具本身的測試在 `tools/test_build.py`，用 `python3 -I -m unittest discover -s docs/toolkit/tools` 執行；修改 `build.py` 時依 `CODING_STANDARDS.md` 第 14 條補測試。
