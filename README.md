# 多代理 AI 輔助程式開發測試工具包

替 AI 輔助開發（vibe coding）產出的應用做安全測試的工具包。核心做法是：測試需求由應用負責人確認、不從程式碼現況推導；測試只在隔離的本機環境執行；判定依實際狀態，不只看回應碼。

## 目前的狀態

- **設計文件是草案。** 規格、設計說明與審查紀錄都標示為架構設計草案，不是已實作或已驗證的聲明。
原型以 **Next.js 與 Supabase 的物件越權案例**為主。內附樣本透過本機 Supabase 堆疊（E1）驗證權限。可執行的最小流程、跨版本設計與驗收進度分開記錄。詳見[版本範圍](docs/toolkit/v0.1-scope.md)與[執行及部署圖](docs/toolkit/spec.md#定義主流程)。

| 路徑 | 目前可執行的行為 | 限制 |
| --- | --- | --- |
| v0.1a 預設掃描 | 核對確認清單、授權與宣告，在 E1 依序執行案例，以獨立觀測判定，輸出 JSON、Markdown 與證據包 | 基準答案尚待第二人覆核。一般靜態分析與架構重建標為 `not_run`，目前有 SQL 遷移檔盤點。 |
| v0.1b 單模型審查 | 用 `--model` 選擇已登錄的 Gemini、OpenAI 或 Claude。組裝報告時可審查盤點切片，先檢查路由、能力、預算與遮罩，回答也要掃描。 | 預設不呼叫模型。模型候選須去重、補證或交由人工確認，不會直接增加本輪請求。控制區外部測試憑證仍待完成（#21）。 |
| v0.2 有界回饋 | 設定 `limits.feedback` 並提供 `--feedback-state`，可把範圍內的新觀測轉為候選測試宣告。 | 預設關閉。重新導向只記錄，不自動跟隨。候選要經人工確認，才能納入日後的掃描。 |

可從[需求追蹤矩陣](docs/toolkit/v0.1-rtm.md)查找條文對應的程式與測試。追蹤狀態只表示能找到引用。驗收仍須核對執行紀錄與第二人覆核結果。

### 執行與驗收邊界

- **執行位置**　行為者從宿主機控制區送出請求，觀測者另以資料庫唯讀角色查證。獨立動態測試執行區仍屬後續設計。配方有建置命令時，才使用來源唯讀、停用網路且限制資源的建置容器。
- **網路與預算**　E1 使用內部網路，宿主機透過回送入口存取；入口只放行與執行工具同一使用者的連線，因為資料庫仍用 CLI 固定的預設密碼。每次準備環境另產生這次執行的 JWT secret 與 secret API key，啟動後核對；啟動與每次重置後，另核對判定讀取的資料表是一般資料表、沒有規則，也沒有可能干擾觀測的事件觸發器或 `pg_catalog` 物件（詳見[〈定義：E1 隔離〉](docs/toolkit/spec.md#定義e1-隔離)）。模型適配器在控制區另核對允許的供應商與主機。允許模型端點不會開放 E1 對外連線。執行受請求數、時間及模型費用限制。
- **中止與續跑**　中止時停止派送、登出並清理環境。使用 `--resume` 時核對輸入，並以控制區金鑰（由 `secret_salt` 導出）驗證先前的執行日誌與封存紀錄，沿用已有明確結果的案例，剩餘案例在新環境執行；`ScanManifest` 沒有引用 `secret_salt` 的執行不能續跑。報告列出未驗證項目、證據缺口與清理結果。
- **人工覆核**　覆核紀錄採用平台帳號。放寬預設的項目若尚無第二人決定，仍以單人核准生效並列入定期覆核。第二人退回後不再套用。
- **供應鏈**　[支援矩陣](toolkit/support-matrix.json)記錄預期版本、來源、摘要及變更紀錄。E1 啟動前核對來源與摘要，啟動後核對容器映像 ID。AG-17 檢查固定內容與變更紀錄，無法據此判定映像沒有已知弱點或產物已有簽章。[供應鏈稽核](.github/workflows/supply-chain.yml)以同一份執行映像封存檔核對兩套掃描結果。既有 CI 分別執行[文件與快速測試](.github/workflows/docs-check.yml)及[環境測試](.github/workflows/env-tests.yml)（含發布驗收工作 release-acceptance）；後者在 PR 與 main 推送時只有改到 `toolkit/`、`samples/`、`rust/`、`rust-toolchain.toml` 或 env-tests.yml 才觸發，另有每日排程與手動執行；純文件 PR 不會觸發。

## 工具包供應鏈

安裝鎖定依賴後，在 Linux x86_64 的專用 Docker 主機先執行 `.venv/bin/python -I toolkit/tools/rebuild_services.py`，再執行 `bash toolkit/tools/supply-chain.sh scratch/audit-001 --images`。輸出含 CycloneDX SBOM、公告比對和建置來源紀錄。每次使用新目錄。發布門檻、例外、更新與回復見 [SECURITY.md](SECURITY.md)。

## 目錄

| 路徑 | 內容 |
| :--- | :--- |
| `docs/toolkit/` | 設計文件：規格 `spec.md`、設計說明 `design-notes.md`、審查處置紀錄 `review-log.md`、《v0.1 最小範圍》。維護規則見 [`docs/toolkit/README.md`](docs/toolkit/README.md) |
| `docs/adr/` | 架構決策紀錄（文件拆分、實作語言 Python 與 Rust、Python 與 Rust 的銜接方式、先驗證元件再使用、回歸與發布分開判定、憑證依用途分離） |
| `docs/agents/` | 議題追蹤器、分流標籤與領域文件的使用約定 |
| `toolkit/` | 原型程式、結構檔案（`schemas/`）、模型登錄表（`model-registry.json`）、政策範本、快速測試與環境測試（`tests/`） |
| `rust/` | 零 `unsafe` Rust 元件工作區（`maz-secrets`，見 ADR-0003） |
| `samples/` | 受測樣本：`object-authz` 的有漏洞版、修補版、合法行為版、寬鬆更新政策版，以及各自只讓拒絕案例一項驗證不成立的兩個版本（拒絕訊息洩漏內容、回應 403 但有副作用）、只檢查擁有者、整列可更新，讓前成員擁有者進來、也讓擁有者把文件移到另一個租戶的版本（`owner-only-policies`），另有有界回饋（v0.2）用的未涵蓋候選版（`uncovered-candidate`） |
| `GLOSSARY.md` | 核心術語；文件與議題一律用這裡的說法 |
| `CODING_STANDARDS.md` | 程式與文件的審查標準 |

## Rust 元件在 v0.1 的使用情形

| 元件 | Python 如何呼叫 | 目前使用位置 |
| :--- | :--- | :--- |
| `maz-secrets` | 每次呼叫啟動子程序，以 JSON 讀寫標準輸入與輸出，並設定逾時 | 一次執行有模型審查時以它遮罩送往模型的內容，找不到執行檔時前置檢查受阻（先執行 `cargo build --locked --manifest-path rust/Cargo.toml`），不改用 Python 掃描器。規則逐條依照 Python 掃描器，由差異比對測試核對；報告記下它的規則版本與執行檔摘要。 |

SQL 盤點與 E1 回送連線統一由 Python（`toolkit/extract.py`、`toolkit/forward.py`）負責；原實驗性質、未進入執行期路徑的 `maz-extract` 與 `maz-relay` 已於 v1.4.135 移除，避免重複實作的維護負擔（見 ADR-0003）。

實作流程與部署邊界見[規格第 3 章](docs/toolkit/spec.md#定義主流程)。Rust 呼叫介面見 [rust_bridge.py](toolkit/rust_bridge.py)。

## 開始使用

快速測試需要 Linux x86_64 的 CPython 3.12、3.13 或 3.14，另需鎖定的相依套件，以及建置好的 Rust 元件：有模型審查的執行以 `maz-secrets` 遮罩，沒有它的執行檔就受阻。Rust 工具鏈由 `rust-toolchain.toml` 指定。E1 掃描與環境測試另需 Docker 和支援矩陣指定的 Supabase CLI。

```sh
# 安裝相依套件（雜湊鎖定）；工具列腳本可直接用 .venv/bin/python -I 執行，不一定要做可編輯安裝
bash toolkit/tools/install.sh
# 選用的命令列入口
# .venv/bin/python -I -m pip install --no-build-isolation --no-deps -e .
# 只支援從簽出的倉庫做可編輯安裝（-e）：工具包還會讀取套件以外的內容（CI 設定、樣本、rust/target 下的 maz-secrets）
# install.sh 會刪除並重建既有的 .venv；鎖定檔另含快速測試用的 markdown-it-py（只做 -e . 不會安裝它）

# 建置 Rust 元件（Cargo.lock 照原樣使用）
cargo build --locked --manifest-path rust/Cargo.toml

# 快速測試：不需要 Docker，環境測試會略過
.venv/bin/python -I -m unittest discover -s toolkit/tests -t .

# 只跑一個檔案
.venv/bin/python -I -m unittest discover -s toolkit/tests -t . -p test_scan.py
```

第一次執行 E1 前，請先依上方供應鏈步驟重建 GoTrue 與 PostgREST。環境測試會啟動真的 Supabase 堆疊，過往一輪約 45 到 55 分鐘，不含重建。用專用腳本讓它脫離目前的工作階段執行；腳本自己使用 `.venv`，不必先啟用：

```sh
export MAZ_SUPABASE_BIN="$(toolkit/tools/fetch-supabase-cli.sh)"   # 取得並驗證固定版本的 Supabase CLI
toolkit/tools/run-env-tests.sh NAME                                # 啟動；記錄在 scratch/logs/NAME.log
toolkit/tools/run-env-tests.sh --status NAME                       # 查進度與失敗
```

## 離線機密掃描

```sh
.venv/bin/python -I toolkit/tools/scan_secrets.py PROJECT_DIR
```

可單獨執行，不呼叫模型或 Docker。JSON 輸出到標準輸出，若要保留請寫到受測目錄之外。指紋每次重新加鹽，僅限當次比對。結束碼 0 表示掃描範圍內沒有命中，1 表示命中，2 表示掃描失敗、不完整或沒有可掃描檔案；掃描不完整時，即使有命中也回傳 2。`.git` 和 `node_modules` 不在範圍內。檔案路徑只能提示可能公開，請另以發布清單核實。

## 執行一次掃描

需要支援 CPU、記憶體及程序數限制的專用 Docker 主機與支援矩陣固定的 Supabase CLI。重建與 E1 需要 Docker 傳統映像儲存模式（overlay2），確認以配置摘要識別映像。使用獨立主機，勿變更共用 Docker 設定。啟動與重置前會核對四個服務映像的儲存庫及摘要，啟動後再核對實際映像 ID。已驗證映像會保留在 `maz-e1-*.invalid` 本機標籤下，讓固定版本 CLI 只用此快取。不要覆寫此保留網域或讓其他作業同時變更本機映像。先在受測來源之外選一個新的控制區目錄。以內附樣本為例，從 repo 根目錄建立範本：

```sh
.venv/bin/python -I toolkit/tools/init_manifest.py \
  --project samples/object-authz/vulnerable \
  --sample-id object-authz/vulnerable \
  --control-dir scratch/control-example
```

1. 工具寫出 `manifest.json`、控制區鹽值 `secret-salt.json` 和未簽發的授權範本 `authorization.template.json`。`--sample-id` 應與建置配方的 `sample` 相符。目錄裡已有其中任何一個檔案（或已簽發的 `authorization.json`）時工具拒絕執行、不改動任何檔案：鹽值一換，先前報告的機密指紋就對不起來。
2. **測試授權由應用負責人簽發，工具不代簽。** 負責人填好範本的簽發者、責任角色、期間、資料範圍與允許操作，存成 `authorization.json`，再以自己的 SSH 金鑰簽署（`ssh-keygen -Y sign -f 金鑰 -n MultiAgentZeta-authorization authorization.json`，產生 `authorization.json.sig`）；這把金鑰須以 PR 列入 `toolkit/trusted-signers`，對應授權紀錄的 `roles.app_owner`。接著執行下面的指令，把它的內容摘要寫進 `manifest.json`。確認清單也寫回摘要後，以 `init_manifest.py --current-versions --control-dir …` 依 `manifest.json` 寫出未簽的目前版本指標 `current-versions.json`（列出目前有效的授權紀錄與確認清單摘要，效期 7 天；已有的指標會被取代，舊簽章一併移除），負責人核對後以 `-n MultiAgentZeta-current-versions` 簽署。指標過期或沒有列入這份授權紀錄時不會執行，所以每 7 天要重發、重簽一次。在這之前執行掃描只會得到受阻的報告，不會啟動環境。

   ```sh
   .venv/bin/python -I toolkit/tools/init_manifest.py --reference-authorization --control-dir scratch/control-example
   ```

3. 在 `manifest.json` 填入提交、受測範圍（允許的操作與資料範圍在範本中是空的）、測試宣告及對應需求；範本的 `tests` 為空。確認清單可用工具產生、更新與更新摘要（工具只產生待確認項目，不代負責人確認）：

   ```sh
   .venv/bin/python -I toolkit/tools/confirmation_list.py generate  --control-dir scratch/control-example
   # 負責人逐項確認 confirmation-list.json 並簽署（ssh-keygen -Y sign -n MultiAgentZeta-confirmation-list，
   # 沒有有效簽章時清單中的處理一律當待確認）後，寫回摘要並檢查狀態：
   .venv/bin/python -I toolkit/tools/confirmation_list.py reference --control-dir scratch/control-example
   .venv/bin/python -I toolkit/tools/confirmation_list.py status    --control-dir scratch/control-example
   ```

   完整輸入範例見 [test_scan.py](toolkit/tests/test_scan.py) 的 `manifest()`。
4. 預設掃描不呼叫模型。控制區若選用 `--model gemini-flash`，須有核准的資料分類與供應商、可用預算及測試憑證（`GEMINI_API_KEY`）；選用 `--model openai-sol`（`gpt-6.1-sol`，Responses API）時，供應商為 `openai`，憑證為 `OPENAI_API_KEY`，端點主機 `api.openai.com` 須在 `network_allowlist` 內；選用 `--model anthropic-sonnet`（`claude-sonnet-5-5`，Messages API）時，供應商為 `anthropic`，憑證為 `ANTHROPIC_API_KEY`，端點主機 `api.anthropic.com` 須在 `network_allowlist` 內。隨附的 Gemini、OpenAI 與 Claude 登錄項目都沒有快取的能力驗證，所以執行會先送出一個不含受測內容的最小探測請求，帳號、模型與結構化輸出三項都成立才派送審查任務。加上 `--capability-record 控制區內的檔案` 時，探測成功的結果會存入該檔案（不含憑證），同一模型與同一憑證在 24 小時內的下一次執行不再探測；不加這個參數則每次執行都探測。探測對供應商回應碼的判讀尚未對真實端點驗證。初始化範本的供應商允許清單預設為空，不加入供應商就不會送出任何請求。
5. 工具啟動的子程序（Supabase CLI、Docker 命令、機密掃描器）只拿到固定清單內的環境變數（`PATH`、`HOME`、語系、Docker 與代理設定等，完整清單見規格〈定義：E1 隔離〉）。你的環境若需要讓它們拿到其他變數，在 `MAZ_CHILD_ENV` 以逗號或空白列出名稱；名稱或值看起來是憑證的仍不會傳。
6. 有界回饋（原型 v0.2）預設不啟用。在 `ScanManifest` 的 `limits.feedback` 設定四項上限後，範圍內的新觀測可列出候選測試宣告，經人確認後才在之後的執行中測試。跨輪的回合數、累計費用、累計時間與已見的觀測由控制區的回饋狀態紀錄保存，執行時加上 `--feedback-state 控制區內的檔案`；沒有這個參數或紀錄讀不出來時，這一輪不提出任何宣告。前一輪的狀態不寫進 `ScanManifest`。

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

判定讀取的資料表（`public.documents` 與 `observer.select_on` 列出的表）須是一般資料表，不能是檢視（view）或帶規則的表；E1 在啟動後與每次重置後都會核對，不符時受阻。

## 安全檢查

- E1 使用本機預設 Docker 通訊端。啟動與重置會核對支援矩陣中的四個服務，來源或摘要不符時受阻。先檢查支援矩陣與本機映像，勿跳過驗證。
- 無模型執行在專案可讀、執行完整或部分完成時進行本機機密掃描。報告的 `project_secrets` 列出結果。可能公開的路徑仍需另行查證是否可下載。
- 在簽出的倉庫執行 `bash toolkit/tools/supply-chain.sh scratch/evidence --images`，輸出目錄須尚未存在。這會下載已固定的工具、公告資料庫與映像，產生元件清單、機密掃描結果、CycloneDX SBOM 和公告比對結果。省略 `--images` 只做來源檢查。詳見[供應鏈政策](docs/toolkit/supply-chain-policy.md)。
- 發布前按[發布檢查表](docs/toolkit/release-checklist.md)核對每項證據。回歸通過仍可能缺少獨立驗收。

## 內附樣本的驗收

`toolkit/tools/acceptance_run.py` 與 `toolkit/tests/acceptance_set.py run` 預設採 `--mode regression`，只判斷已評估群組。發布時加 `--mode release`，要求整體通過、獨立覆核完成且沒有待處理或未評估項目，`acceptance_run.py` 另要以 `--manifest RUN=PATH` 給每次執行的 `ScanManifest`，用它引用的鹽值核對封存紀錄的鑑別碼。目前樣本無法涵蓋全部要求，發布判定也一律列出尚未完成的 v0.1b 真實模型驗收（`live_model_acceptance`），所以發布驗收必定回傳 1。兩個模式都保留評估紀錄。發布驗收需在專用主機設定 `MAZ_ENV_TESTS=1` 並執行 `toolkit/tests/acceptance_set.py run --mode release --env-log scratch/logs/NAME.log`。該套件會額外執行 17 組控制測試，跳過或未執行的案例會阻擋驗收。涵蓋 23 組的部分案例仍不足以證明每條要求都通過。

倉庫自己的樣本（`samples/object-authz`）有 v0.1 基準答案（`ground-truth.json`，七次執行，其中一次是故障注入的無法判定執行）；v0.2 另有 `ground-truth-v0.2.json` 的兩次執行。下面兩個指令是樣本維護者用的，放在 `toolkit/tests/` 而不是工具目錄：它會以樣本負責人的身分確認清單項目並簽發測試授權，這是工具包自己不做的事。

- **一次跑完七次掃描並評估**（需要 Docker 與 Supabase CLI，要跑七個堆疊的時間）：

  ```sh
  export MAZ_SUPABASE_BIN="$(toolkit/tools/fetch-supabase-cli.sh)"
  .venv/bin/python -I toolkit/tests/acceptance_set.py run --out scratch/acceptance-set
  ```

  每次執行的封存報告在 `scratch/acceptance-set/<執行名稱>/`，各次執行的控制區紀錄在 `control/`，驗收紀錄在 `acceptance/`。預設為回歸模式，加入 `--mode release` 會套用發布判定。結束碼與 `acceptance_run.py` 相同；任何一次掃描沒有寫出報告時為 3，不做評估。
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

## Bedrock 與合併前簽署

[Bedrock 檢查](toolkit/tools/bedrock_check.py)只送出一個要求回覆 JSON 的合成提示，無須樣本或專案資料。須事先授權計費、在信任的控制環境設定以連字號加十二位帳號結尾的 AWS_PROFILE，並提供短效 IAM 身分。請勿將憑證或設定檔加入儲存庫。

```sh
python3.12 -m venv scratch/bedrock
scratch/bedrock/bin/python -I -m pip install --require-hashes --only-binary=:all: -r toolkit/bedrock.lock
scratch/bedrock/bin/python -I -m pip check
AWS_REGION=ap-southeast-1 MAZ_LIVE_MODEL_TESTS=1 scratch/bedrock/bin/python -I toolkit/tools/bedrock_check.py --live
```

檢查依序呼叫 STS GetCallerIdentity、Bedrock ListFoundationModels 和 InvokeModel。只接受新加坡區域目錄中唯一啟用且支援隨需文字推論的 Anthropic Claude Opus 4.8，無法確認時停止。成功須取得結構化結果與用量。SDK 的連線和讀取逾時分別為 5 秒與 50 秒。這是獨立的整合測試，尚未核實定價、資料保留條件與掃描總時限，因此未加入一般掃描的 `--model` 清單。

[候選簽署流程](.github/workflows/candidate.yml)須先經獨立審查部署在受保護的 main。確認基準答案覆核、發布證據與最新提交均已核准後，從 main 以 `gh workflow run candidate.yml --ref main -f pr=PR編號 -f sha="$(gh pr view PR編號 --json headRefOid --jq .headRefOid)"` 啟動。流程核對來源、基底、核准、合併狀態、三版快速測試、E1、發布驗收和 audit，以及對應執行次數的唯一產物。簽署工作只接收摘要和候選資料。驗章會重新下載比對，並限制 GitHub 託管執行器、工作流程與 main 版本。只有 verify 實際成功且提交與基底仍相符時才可採用。跳過、缺件、重跑後證據過期或僅有本機雜湊均不算通過。

候選證明記錄通過檢查的 PR 建置產物及工作編號。它不證明可重現建置，也不取代合併至 main 後的來源證明。人工覆核內容仍須另外查驗。
