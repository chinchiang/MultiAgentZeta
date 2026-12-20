# 多代理 AI 輔助程式開發測試工具包

替 AI 輔助開發（vibe coding）產出的應用做安全測試的工具包。核心做法是：測試需求由應用負責人確認、不從程式碼現況推導；測試只在隔離的本機環境執行；判定依實際狀態，不只看回應碼。

## 目前的狀態

- **設計文件是草案。** 規格、設計說明與審查紀錄都標示為架構設計草案，不是已實作或已驗證的聲明。
- **原型只涵蓋 v0.1 的最小流程**：對 Next.js 加 Supabase 專案做已知的物件越權測試，環境是本機的 Supabase 堆疊（E1）。v0.1 分兩階段驗收：v0.1a 是不呼叫模型的流程（程式已實作，供應鏈群組已固定，基準答案第二人覆核列為待處理事項），v0.1b 是單模型審查（進行中）。範圍見 [`docs/toolkit/v0.1-scope.md`](docs/toolkit/v0.1-scope.md)。
- **已實作的工作階段**：前置檢查、威脅與測試規劃（由確認項目與盤點產生威脅清單，測試宣告經受控轉換成為測試；不呼叫模型）、動態執行、判定與報告。模型審查已有最小路徑，但只接受程式交給它的適配器，測試使用回放適配器。命令列預設不呼叫模型；指定 `--model` 可選用已登錄的 Gemini、OpenAI 或 Claude 適配器。能力驗證有效、資料分類及供應商明確獲准且費用足額時，才可送出。模型的候選在成為威脅前去重（描述相似但入口、根因或權限路徑不同的不合併），證據不足的進補證隊列而不拒收；審查模型沒有儲存庫的寫入或合併權限。送往模型的內容先經機密掃描與遮罩，掃描失敗就不送出；模型的回答讀取前再掃描一次。受測內容與模型輸出中讀起來像指令的文字只列為警示交由覆核，不改變任何決定；每個候選都可回溯到產生它的模型、任務、審查組合版本與輸入摘要。回應指向計畫外的位置（重新導向）時只建立觀測紀錄並列入報告的未驗證清單，不新增測試、不前往該位置。靜態與架構分析尚未實作，報告裡標為 `not_run`。
- **還沒有的部分**：《v0.1 最小範圍》的 v0.1b 必做條文中，控制區外部測試憑證（#21）尚未完成；動態測試執行區不在 v0.1 範圍內（行為者請求由控制區送出，`TK-IDN-013` 標為可延後）；`ScanManifest` 的執行限制中，請求數、時間與模型費用帳本會在派送前實際限制執行，案例固定依序執行所以並行數不會超過上限，網路允許清單還只檢查有沒有填（E1 堆疊一律阻擋對外連線，清單所列目的地不會開放）。進度見 [#1](https://github.com/chinchiang/MultiAgentZeta/issues/1) 的子議題。
- **已有的部分**：從 `ScanManifest` 到 JSON 報告與 Markdown 的一次執行；S2 預設政策範本；確認清單；測試授權紀錄；覆核紀錄（決定者取自平台帳號）；報告驗證；觀測者與行為者兩條取得通道的分離；E1 堆疊的隔離（專用內部網路阻擋對外連線與外部名稱解析、宿主機只經本機回送位址進入、啟動後檢查每個容器、每個容器設定 CPU、記憶體與程序數限制）；建置沙盒（配方的建置命令在沒有網路、非特權、來源唯讀且有資源限制的容器內執行，碰到限制即受阻並記錄；沙盒內不能下載套件）；最低證據包與報告必備內容（逐項列出具備、缺件與不適用，報告寫出後封存）；中止與清理（操作者以 SIGINT／SIGTERM 中止、系統在時間用盡或重置失敗時中止，依序停止派送、登出測試身分、銷毀環境並查證無殘留，報告記下原因、各步驟時間與三項中止時間）；續跑（`--resume` 加上先前的輸出目錄：已有明確結果的案例沿用不重送，其餘在新環境重跑；強制中斷後依執行日誌續跑；兩次執行的輸入不同即拒絕）；v0.1 驗收（`toolkit/tools/acceptance_run.py` 以對照樣本的基準答案比對各次掃描的報告，依驗收群組寫出驗收紀錄；任一關鍵案例不符即該群組未通過，不算比例。供應鏈群組列出的元件都有版本、來源、摘要與變更紀錄；基準答案尚無第二人覆核）；放寬預設的第二人核准（不適用、合法例外與網域例外須由提出者以外的平台帳號核准；沒有第二人決定時照常生效並標示單人核准、列入定期覆核；第二人退回即不套用）。

## 目錄

| 路徑 | 內容 |
| :--- | :--- |
| `docs/toolkit/` | 設計文件：規格 `spec.md`、設計說明 `design-notes.md`、審查處置紀錄 `review-log.md`、《v0.1 最小範圍》。維護規則見 [`docs/toolkit/README.md`](docs/toolkit/README.md) |
| `docs/adr/` | 架構決策紀錄（文件拆分、實作語言 Python 與 Rust、Python 與 Rust 的銜接方式） |
| `docs/agents/` | 議題追蹤器、分流標籤與領域文件的使用約定 |
| `toolkit/` | 原型程式、結構檔案（`schemas/`）、模型登錄表（`model-registry.json`）、政策範本、快速測試與環境測試（`tests/`） |
| `rust/` | 零 `unsafe` Rust 元件工作區（`maz-secrets`，見 ADR-0003） |
| `samples/` | 受測樣本：`object-authz` 的有漏洞版、修補版、合法行為版、寬鬆更新政策版，以及各自只讓拒絕案例一項驗證不成立的兩個版本（拒絕訊息洩漏內容、回應 403 但有副作用） |
| `GLOSSARY.md` | 核心術語；文件與議題一律用這裡的說法 |
| `CODING_STANDARDS.md` | 程式與文件的審查標準 |

## Rust 元件在 v0.1 的使用情形

| 元件 | Python 如何呼叫 | 目前使用位置 |
| :--- | :--- | :--- |
| `maz-secrets` | 每次呼叫啟動子程序，以 JSON 讀寫標準輸入與輸出，並設定逾時 | 一次執行有模型審查時以它遮罩送往模型的內容，找不到執行檔時前置檢查受阻（先執行 `cargo build --locked --manifest-path rust/Cargo.toml`），不改用 Python 掃描器。規則逐條依照 Python 掃描器，由差異比對測試核對；報告記下它的規則版本與執行檔摘要。 |

SQL 盤點與 E1 回送連線統一由 Python（`toolkit/extract.py`、`toolkit/forward.py`）負責；原實驗性質、未進入執行期路徑的 `maz-extract` 與 `maz-relay` 已於 v1.4.135 移除，避免重複實作的維護負擔（見 ADR-0003）。

實作流程與部署邊界見[規格第 3 章](docs/toolkit/spec.md#定義主流程)。Rust 呼叫介面見 [rust_bridge.py](toolkit/rust_bridge.py)。

## 開始使用

快速測試需要 Python 3.12 以上、鎖定的相依套件，以及建置好的 Rust 元件：有模型審查的執行以 `maz-secrets` 遮罩，沒有它的執行檔就受阻。Rust 工具鏈由 `rust-toolchain.toml` 指定。E1 掃描與環境測試另需 Docker 和支援矩陣指定的 Supabase CLI。

```sh
# 安裝相依套件（雜湊鎖定）；工具列腳本可直接用 .venv/bin/python -I 執行，不一定要做可編輯安裝
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r toolkit/requirements.lock
# 若要安裝 maz-scan、maz-init 等命令列入口（-e），Python 3.12+ 虛擬環境預設不含 setuptools，需先有 setuptools>=68：
#   .venv/bin/python -m pip install --no-deps -e .
# 只支援從簽出的倉庫做可編輯安裝（-e）：工具包還會讀取套件以外的內容（CI 設定、樣本、rust/target 下的 maz-secrets）

# 建置 Rust 元件（Cargo.lock 照原樣使用）
cargo build --locked --manifest-path rust/Cargo.toml

# 快速測試：不需要 Docker，環境測試會略過
.venv/bin/python -I -m unittest discover -s toolkit/tests -t .

# 只跑一個檔案
.venv/bin/python -I -m unittest discover -s toolkit/tests -t . -p test_scan.py
```

環境測試會啟動真的 Supabase 堆疊，跑一輪約 45 到 55 分鐘。用專用腳本讓它脫離目前的工作階段執行；腳本自己使用 `.venv`，不必先啟用：

```sh
export MAZ_SUPABASE_BIN="$(toolkit/tools/fetch-supabase-cli.sh)"   # 取得並驗證固定版本的 Supabase CLI
toolkit/tools/run-env-tests.sh NAME                                # 啟動；記錄在 scratch/logs/NAME.log
toolkit/tools/run-env-tests.sh --status NAME                       # 查進度與失敗
```

## 執行一次掃描

需要 Docker 與支援矩陣固定的 Supabase CLI。先在受測來源之外選一個新的控制區目錄。以內附樣本為例，從 repo 根目錄建立範本：

```sh
.venv/bin/python -I toolkit/tools/init_manifest.py \
  --project samples/object-authz/vulnerable \
  --sample-id object-authz/vulnerable \
  --control-dir scratch/control-example
```

1. 工具寫出 `manifest.json`、控制區鹽值 `secret-salt.json` 和未簽發的授權範本 `authorization.template.json`。`--sample-id` 應與建置配方的 `sample` 相符。目錄裡已有其中任何一個檔案（或已簽發的 `authorization.json`）時工具拒絕執行、不改動任何檔案：鹽值一換，先前報告的機密指紋就對不起來。
2. **測試授權由應用負責人簽發，工具不代簽。** 負責人填好範本的簽發者、責任角色、期間、資料範圍與允許操作，存成 `authorization.json`；接著執行下面的指令，把它的內容摘要寫進 `manifest.json`。在這之前執行掃描只會得到受阻的報告，不會啟動環境。

   ```sh
   .venv/bin/python -I toolkit/tools/init_manifest.py --reference-authorization --control-dir scratch/control-example
   ```

3. 在 `manifest.json` 填入提交、受測範圍（允許的操作與資料範圍在範本中是空的）、測試宣告及對應需求；範本的 `tests` 為空。確認清單可用工具產生、更新與更新摘要（工具只產生待確認項目，不代負責人確認）：

   ```sh
   .venv/bin/python -I toolkit/tools/confirmation_list.py generate  --control-dir scratch/control-example
   # 負責人逐項確認 confirmation-list.json 後，寫回摘要並檢查狀態：
   .venv/bin/python -I toolkit/tools/confirmation_list.py reference --control-dir scratch/control-example
   .venv/bin/python -I toolkit/tools/confirmation_list.py status    --control-dir scratch/control-example
   ```

   完整輸入範例見 [test_scan.py](toolkit/tests/test_scan.py) 的 `manifest()`。
4. 預設掃描不呼叫模型。控制區若選用 `--model gemini-flash`，須有核准的資料分類與供應商、可用預算及測試憑證（`GEMINI_API_KEY`）；選用 `--model openai-sol`（`gpt-6.1-sol`，Responses API）時，供應商為 `openai`，憑證為 `OPENAI_API_KEY`，端點主機 `api.openai.com` 須在 `network_allowlist` 內；選用 `--model anthropic-sonnet`（`claude-sonnet-5-5`，Messages API）時，供應商為 `anthropic`，憑證為 `ANTHROPIC_API_KEY`，端點主機 `api.anthropic.com` 須在 `network_allowlist` 內。隨附的 Gemini、OpenAI 與 Claude 登錄項目都沒有快取的能力驗證，所以執行會先送出一個不含受測內容的最小探測請求，帳號、模型與結構化輸出三項都成立才派送審查任務。加上 `--capability-record 控制區內的檔案` 時，探測成功的結果會存入該檔案（不含憑證），同一模型與同一憑證在 24 小時內的下一次執行不再探測；不加這個參數則每次執行都探測。探測對供應商回應碼的判讀尚未對真實端點驗證。初始化範本的供應商允許清單預設為空，不加入供應商就不會送出任何請求。
5. 工具啟動的子程序（Supabase CLI、Docker 命令、機密掃描器）只拿到固定清單內的環境變數（`PATH`、`HOME`、語系、Docker 與代理設定等，完整清單見規格〈定義：E1 隔離〉）。你的環境若需要讓它們拿到其他變數，在 `MAZ_CHILD_ENV` 以逗號或空白列出名稱；名稱或值看起來是憑證的仍不會傳。
6. 有界回饋（原型 v0.2）預設不啟用。在 `ScanManifest` 的 `limits.feedback` 設定四項上限後，範圍內的新觀測可列出候選測試宣告，經人確認後才在之後的執行中測試。跨輪的回合數、累計費用與已見的觀測由控制區的回饋狀態紀錄保存，執行時加上 `--feedback-state 控制區內的檔案`；沒有這個參數或紀錄讀不出來時，這一輪不提出任何宣告。前一輪的狀態不寫進 `ScanManifest`。

準備好控制區輸入後執行：

```sh
export MAZ_SUPABASE_BIN="$(toolkit/tools/fetch-supabase-cli.sh)"
.venv/bin/python -I toolkit/tools/scan_run.py --manifest scratch/control-example/manifest.json --out REPORT_DIR
```

`REPORT_DIR` 須在受測專案以外，而且裡面沒有先前的報告；執行後會有 `report.json` 與 `report.md`。結束碼 0 表示寫出了報告，不論執行是完整完成、部分完成或受阻，狀態請看輸出的狀態行；2 表示輸入被拒絕、什麼都沒有開始；3 表示工具本身失敗。

受測專案還沒有建置配方時，可以先產生範本。工具把看檔案就知道的部分填好（來源摘要、遷移檔清單、種子檔位置），其餘留白；範本寫在控制區、不動受測專案，留白的範本會被執行拒絕。由人填好測試資料與它是合成資料的聲明、測試身分、健康檢查與重置檢查後，存成專案裡的 `build-recipe.json`：

```sh
.venv/bin/python -I toolkit/tools/init_manifest.py --recipe-template \
  --project PROJECT_DIR --sample-id SAMPLE_ID --control-dir scratch/control-example
```

## 內附樣本的驗收

倉庫自己的樣本（`samples/object-authz`）有一組基準答案與七次執行。下面兩個指令是樣本維護者用的，放在 `toolkit/tests/` 而不是工具目錄：它會以樣本負責人的身分確認清單項目並簽發測試授權，這是工具包自己不做的事。

- **一次跑完七次掃描並評估**（需要 Docker 與 Supabase CLI，要跑七個堆疊的時間）：

  ```sh
  export MAZ_SUPABASE_BIN="$(toolkit/tools/fetch-supabase-cli.sh)"
  .venv/bin/python -I toolkit/tests/acceptance_set.py run --out scratch/acceptance-set
  ```

  每次執行的封存報告在 `scratch/acceptance-set/<執行名稱>/`，各次執行的控制區紀錄在 `control/`，驗收紀錄在 `acceptance/`。結束碼與 `acceptance_run.py` 相同；任何一次掃描沒有寫出報告時為 3，不做評估。
- **產生基準答案的覆核表**（不執行任何測試，不需要 Docker）：

  ```sh
  .venv/bin/python -I toolkit/tests/acceptance_set.py sheet --out scratch/ground-truth-review.md
  ```

  覆核表逐案例列出測試做什麼、預期結果與依據，並附上該樣本版本的政策原文，供標記者以外的第二人核對。核對完由覆核者在 `ground-truth.json` 填入 `reviewed_by` 與 `reviewed_at`；工具不代填。

## 修改文件

改 `docs/toolkit/`、`GLOSSARY.md` 或 `docs/adr/` 前先讀 [`docs/toolkit/README.md`](docs/toolkit/README.md)。它的版本規則還涵蓋 `CODING_STANDARDS.md`、代理說明、`.github/workflows/`、`.githooks/` 與 CI 執行的檢查工具：改到其中任何一個都要升版。提交前執行：

```sh
python3 -I docs/toolkit/tools/build.py --check
git config core.hooksPath .githooks   # 每個複本一次，啟用提交前檢查
```

## 工作流程

議題與規格放在 GitHub Issues（`chinchiang/MultiAgentZeta`），票的格式與分流標籤見 [`docs/agents/issue-tracker.md`](docs/agents/issue-tracker.md) 與 [`docs/agents/triage-labels.md`](docs/agents/triage-labels.md)。給程式代理的指示在 [`AGENTS.md`](AGENTS.md)。
