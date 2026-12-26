# 安全問題回報與修補

目前維護範圍是 main 上的 v0.1 原型。尚未發布通過獨立驗收的 Stable 版本。請只在獲授權、隔離且使用合成資料的環境執行。

## 回報

此公開倉庫尚未啟用 GitHub 私密弱點回報。請在 [GitHub Issues](https://github.com/chinchiang/MultiAgentZeta/issues/new) 僅提出「需要私密安全回報管道」，等維護者確認管道後再私下交付內容。公開討論不附重現細節、憑證、原始日誌或受測專案資料。若已發生憑證外洩，請先由憑證管理者撤銷、輪替並核對使用紀錄。

私下回報請附受影響的提交、元件、作業系統、預期與實際結果、最小合成樣本和已遮罩的證據。使用者專案中的問題交由該專案負責人處理。

## 分流與揭露

維護者先確認影響及受影響版本，記錄負責人、修補和回復方法。修補須附上可重現原問題的回歸測試，重新檢查受影響的信任邊界與發布證據。依[供應鏈政策](docs/toolkit/supply-chain-policy.md)處理元件公告。維護者與回報者協調揭露時點，提供修補版本、影響範圍及必要的輪替或升級步驟。

## 重跑與判讀

完整稽核與 E1 啟動前須先執行 `.venv/bin/python -I toolkit/tools/rebuild_services.py`。

在乾淨的 Linux x86_64 工作區，依 README 安裝鎖定的 Python 套件並備妥指定的 Rust 工具鏈。使用自己的空白或可信快取，避免和其他使用者共用可寫目錄。

```sh
bash toolkit/tools/supply-chain.sh scratch/audit-001 --images
.venv/bin/python -I toolkit/tools/supply_chain.py --verify --out scratch/audit-001/audit
```

稽核命令每次用新目錄。整合檢查核對來源、基底、編譯器與實際執行映像。根目錄保存來源及各執行映像的 Syft 與 Trivy 證據，以下三個檔案在 audit 子目錄。任何非零狀態都不得發布。內部工具 `toolkit/tools/supply_chain.py` 加上 `--inventory-only` 只在本機離線建置並產生清單，需已備妥依賴，成功回傳 0 時公告狀態仍是 `not_evaluated`。驗證命令比對本機來源、工具版本、材料與產物摘要，無法驗證簽章或取代發布檢查。

| 檔案 | 範圍與限制 |
| --- | --- |
| `bom.cdx.json` | CycloneDX 1.6。Python 依 pyproject 與 lock 區分直接、間接與安裝工具，候選 wheel 雜湊在屬性中。另列 Cargo.lock、支援矩陣、CI 動作、規則、實際建置的 maz-secrets 和可辨識的映像套件。完整模式依固定摘要的官方 schema 驗證。清單標為不完整，無法保證還原所有靜態連結元件。 |
| `audit.json` | 逐一向 PyPI 查詢鎖定版本、撤回狀態、wheel 雜湊與公告。Trivy 以當期資料庫比對外部 crate 及 Linux amd64 映像，記錄資料庫時間與實際來源。沒有外部 crate 時標示不適用。先掃描遠端基底，再用 Docker 傳統映像儲存模式製作並掃描實際執行映像。若矩陣列出 ECR 來源但無法取得，僅嘗試相同摘要的 Supabase GHCR 或 Docker 官方庫。 |
| `provenance.json` | 未簽署的 in-toto Statement，使用 SLSA provenance v1 格式。記錄提交、工作區狀態、未忽略檔案內容摘要、材料與三個輸出摘要。保留原始建置目錄以便核對。 |

工具包自身的公告檢查不涵蓋受測應用、授權合規、惡意套件、名稱混淆或實際可利用性。公告來源與映像服務會收到查詢的公開套件版本或映像識別碼。資料缺失、無法確認摘要、資料庫到期、作業系統停止支援、無法辨識套件或版本均阻擋發布。Critical、High、Unknown 阻擋，Medium、Low 由維護者登記追蹤。PyPI 公告未統一提供嚴重度，未撤回者一律按 Unknown 處理。

## 更新與回復

1. Dependabot 每週檢查 GitHub Actions、Rust（`rust/`）、Python（pip，倉庫根目錄）與重建用的 Go 模組（`toolkit/rebuild/`）；它提出的 Python 與 Go 更新仍須依第 2 步同步雜湊鎖定檔與重建鎖定值。維護者每週在只安裝鎖定套件的虛擬環境執行 `.venv/bin/python -I -m pip list --outdated --only-binary=:all:`，同步查核支援矩陣中映像與工具的上游公告。收到 Critical 或停止支援通知即暫停相關發布並優先處理。
2. 用 PR 更新。Python 同步宣告及 lock，逐項核對上游 wheel 雜湊與支援的 Python 版本。Rust 審查 Cargo.lock 來源、校驗碼與新增建置腳本。映像以供應商版本、平台及摘要核對，動作核對官方提交完整 SHA。同步更新 `toolkit/support-matrix.json` 的固定內容、測試紀錄與回復方式，遵守文件版本規則。禁止自動合併。
3. 在新環境重跑鎖定安裝、快速測試、文件檢查與完整供應鏈檢查。映像改動另跑 E1 相容測試。比對前後清單、缺口和公告，將執行連結與回復目標附在 PR。
4. 發生回歸時停止部署，保留失敗證據。在修復分支用 `git revert <更新提交>` 一併還原鎖定檔、設定及矩陣，依規則另升文件版本，再走相同檢查與審查。前版若已撤回或無法通過現行門檻，維持停發並向前修補。

## 限期例外

只有 High 可逐筆申請。將 `.github/supply-exceptions.toml` 的空陣列改成下列格式。從報告原樣複製 target、id、package、version。到期日以 UTC 計算，當日即失效，最長 30 日。無效、重複或過期的紀錄會阻擋整次檢查，修復後刪除。日期為 TOML 日期。

```toml
[[exceptions]]
target = "從報告複製含摘要的完整目標"
id = "公告識別碼"
package = "套件名"
version = "安裝版本"
owner = "負責人帳號"
approver = "獨立核准者帳號"
reason = "影響評估、補償控制及移除條件"
issue = "追蹤單連結"
approved = 2026-01-01
expires = 2026-01-15
```

程式只檢查欄位與帳號字串。儲存庫管理者須保護 main、要求獨立審查、更新後撤銷舊核准，並核對核准者與 PR 實際身分。main 規則已要求 supply-chain 的 audit 通過；有既有阻擋項時，所有未解決它們的 PR 都無法合併。政策、工作流程和檢查器的變更同樣需要審查。

## 來源證明

PR、main 推送、每日排程與手動執行都跑 audit。失敗時盡可能保留 JSON。要簽署的 maz-secrets 由獨立的建置工作產出並上傳，該工作只執行簽出、Rust 工具鏈核對與 cargo 建置，不執行上游程式或掃描器；audit 下載這份產物，摘要與建置工作回報的不符時失敗。只有推送 main 且 audit 成功時，獨立工作才可用 GitHub OIDC 為建置工作回報的摘要產生證明；audit 失敗的執行雖然留有該二進位檔，但沒有證明，候選簽署也要求建置工作與 audit 都成功。產物名稱帶建置工作所在的重跑次數，所以只重跑失敗的工作時，audit 找不到這一次的產物而失敗、不會放行；請改為重跑全部工作。該工作不簽署本機 JSON。須確認儲存庫方案支援 GitHub artifact attestations。下載並解壓縮後，使用預期的發布提交驗證，再使用檔案。

```sh
gh attestation verify maz-secrets --repo chinchiang/MultiAgentZeta \
  --signer-workflow chinchiang/MultiAgentZeta/.github/workflows/supply-chain.yml \
  --source-ref refs/heads/main --source-digest "$EXPECTED_COMMIT" --deny-self-hosted-runners
```

## Sprint 3 候選版本的驗收限制

候選映像仍在驗收。固定 CLI 2.122.0 的 `cli_cache` 只表示保留網域下的本機查找鍵。上游來源與版本以支援矩陣的 `image` 和 `digest` 為準。不得由本機查找鍵推斷部署版本。Kong 候選跨主版本且來源改為 Docker 官方庫，閘道配置、登入與路由仍須在支援環境確認。

Kong 3 以已驗證的官方映像為基底。工具加入權限 0700 的 /home/kong 與啟動腳本，補上 CLI 範本缺少的 LMDB 設定並指定連線數，保留原有非 root 使用者與官方入口。支援矩陣固定基底 ID、相容層摘要與執行映像 ID，沿用快取時仍須核對。環境紀錄分列快取名稱、執行映像 ID 與來源名稱及摘要。SBOM 列出腳本與相容層，腳本需另行審查。

`toolkit/image-evidence.json` 是指定 Linux amd64 映像的補充證據。更新時依固定摘要拉取並以 `docker image save` 匯出，在不執行容器的情況下讀取設定檔及各層。核對映像 ID 和未壓縮層的 SHA-256，逐一記錄 ELF 檔案摘要。現有兩個樣本均只有一層。PostgREST 另比對官方發行封裝的摘要及解壓後執行檔。BusyBox 核對硬連結與檔案內版本字串。掃描器僅在映像摘要、設定及層都相符時附上這些檔案。無套件資料庫或靜態連結依賴清單的缺口仍阻擋發布。

本機 rootless Docker 未提供 CPU、記憶體與程序數控制，完整環境測試失敗。請在具備這些控制器的專用主機重跑全部環境測試及供應鏈檢查，保留成功的相容性與恢復測試證據，才可評估發布。

## 安全修補與發布驗證

在專用 Linux amd64 Docker 主機執行。GoTrue、Postgres、Alpine 和 Kong 先核對上游摘要，再下載 `toolkit/security-updates.json` 指定的套件並核對 SHA-256。僅在無網路的臨時容器內以 root 執行發行版套件管理器與安裝腳本。E1 保留服務原本的使用者。封裝套件檔與實際安裝紀錄後，比對固定的層摘要與配置 ID。套件下架或內容不同即停止，不得自動接受替代版。更新時重新核對發行版簽署資料、套件內容和兩次獨立建置結果。

Trivy 另掃描完整修補映像，核對來源層和新增層。稽核報告的 upstream 保留基底公告，執行映像的例外需另以該配置 ID 評估。修補映像失敗時列出基底風險並阻擋發布。GitHub 的 release-acceptance 在另一台乾淨執行機跑發布模式，未評估或缺少獨立審查均不通過。main 簽署後由唯讀工作下載同次建置產物，驗證摘要、簽署流程、來源提交及分支。

## 靜態連結與本機模組的補充證據

2026-12-22 核對 Linux amd64 上游索引、平台 manifest 與配置摘要。此處使用的上游聲明未經獨立簽章驗證，不能等同於本專案的 GitHub 建置簽署。

- PostgREST 16.8 的官方壓縮檔、ELF 雜湊及平台摘要見 `toolkit/image-evidence.json`。從與映像一致的 ELF 擷取 NUL 分隔、含版本及建置識別碼的 GHC unit 字串。對照 [Haskell Security Advisories 固定快照](https://github.com/haskell/security-advisories/tree/1e3dd91437a9d296b90b9d008136902d4dc0dce8/advisories/hackage)，按套件名稱解析到 published 原文，保留文件 SHA-256、CVSS 與受影響區間。這是固定快照，更新時須重新取樣、檢查同名多版本與公告撤回，並核對原生靜態函式庫。名稱和版本命中不代表服務一定可觸發該問題。
- BusyBox 索引的 linux/amd64 關聯 SPDX 僅列出 busybox 1.37.0。subject 為空，也未列出 ELF 中觀察到的 glibc。保留不完整標記。
- GoTrue 索引的 BuildKit 來源聲明列出 supabase/auth 提交。按該提交的 go.mod 追溯到內嵌 godotenv 目錄，記錄 Git tree 與來源聲明摘要於 `toolkit/auth-source.json`。建置使用本機內容，Git tree 不能證明二進位逐位元一致，仍需該分支的公告或可重現建置證據。

Sprint 3.1 上游映像的阻擋項包含 [warp](https://github.com/haskell/security-advisories/blob/1e3dd91437a9d296b90b9d008136902d4dc0dce8/advisories/published/2026/HSEC-2026-0013.md)、scientific、base 以及 GoTrue 使用的 pgproto3/v2。不得以空白的 Trivy 套件清單判定安全。

## Sprint 3.2 候選執行映像

使用 Linux amd64 專用主機與 Docker 傳統映像儲存。先依 README 安裝 Python 依賴。重建工具需要連網下載內容，請預留編譯時間與磁碟空間。GitHub runner 另執行上游 Go 網址驗證測試。Haskell 容器在無網路下編譯。只接受 `toolkit/rebuild/binaries.json` 中的 SHA-256，再以 `toolkit/support-matrix.json` 的衍生映像 ID 核對。若雜湊不符，須查明原因及獨立比對來源，禁止直接改寫鎖定值。

- GoTrue 使用固定提交與 Go 1.27.5 的 `purego` 建置標籤，避免組合語言檔嵌入模組快取絕對路徑，改用 pgx v5 的 pgconn，核對 pop v6.4.1、pgx v5.13.0 及舊 pgproto3/v2 已移除。重建時核對內嵌 godotenv 程式碼雜湊並執行其測試。2026-12-22 比對 Go 官方漏洞庫 4,999 份報告未找到該模組路徑。快照來源見 `toolkit/auth-source.json`，仍須獨立檢查分支特有的變更。
- PostgREST 16.8 使用 GHC 9.12.4 與未最佳化的靜態執行檔。核對 193 組來源壓縮檔及 Cabal 修訂、223 組套件版本的建置計畫。計畫含建置相依，不等於可達程式碼。warp 3.4.17、scientific 0.3.10.0、http2 5.4.14 已超出已審查公告的受影響範圍。base 4.21.2.0 仍符合 [HSEC-2023-0007](https://github.com/haskell/security-advisories/blob/1e3dd91437a9d296b90b9d008136902d4dc0dce8/advisories/published/2023/HSEC-2023-0007.md)，公告沒有列出修復版本。靜態原生函式庫（含 libpq 15.20、OpenSSL 3.0.22）的完整公告比對仍待補齊。
- 配方名稱 busybox 現在使用 Alpine 3.25.1 加上 BusyBox 1.38.0-r13 等固定 APK。舊的獨立 BusyBox SPDX 僅作歷史證據。
- 回復時一併還原支援矩陣、重建工具與鎖檔、掃描及啟動流程，在乾淨環境重新驗證。不得將回復視為安全放行。PR 檢查不具簽署權限，正式簽署及驗證仍須受信任的 main 推送通過稽核。

## Sprint 3.3 編譯環境與覆核

`toolkit/tools/rebuild_services.py` 在限用 Linux amd64、無網路、無主機掛載的一次性 Docker 容器內執行 `toolkit/rebuild/minimize.sh`。請勿在宿主機、長期使用的容器或其他映像內單獨執行精簡腳本。腳本核對原始 dpkg 狀態，移除 Git、curl、SQLite、Kerberos、RPC、GNU gzip 及終端工具等，並用固定來源重建 libacl 2.4.0。此編譯環境不再提供 libc6-dev 的 NIS/RPC 開發相依，移除了 Debian 標為必要的 gzip 及 ncurses-bin。它只用來驗證這一組鎖定來源的 PostgREST 建置，完成即丟棄。回復時一併還原腳本、材料、證據鎖與稽核程式，在空白工作目錄重建。

完整稽核以同一份 Trivy 資料庫分別比對原始映像的 Debian 清單與精簡後的清單。`audit.json` 的 `postgrest-compiler` 項保留 upstream、實際編譯階段的命中及靜態連結清單。CycloneDX 另列編譯階段套件與重建來源。工具核對兩階段的套件名稱和版本、檔案摘要、PostgREST 執行檔摘要，以及 GHC、zlib 的符號對照。缺失、資料不符或掃描失敗均阻擋發布。離線清單模式不執行這些檢查。

2026-12-22 本機以 Trivy 0.77.0、資料庫更新時間 2026-12-22 07:12 UTC 比對，依套件與公告編號計數。原始映像有 4 Critical、207 High、22 Unknown。精簡後的 153 個套件仍有 3 Critical、98 High、10 Unknown。原始映像仍參與準備程序。dpkg 資料不涵蓋主機核心、處理器、手動安裝的編譯工具或所有靜態程式碼。

- [libseccomp 上游公告](https://github.com/seccomp/libseccomp/security/advisories)的七項問題列出修復版本 2.6.1 或 2.6.2。使用 Debian 的 libseccomp2 2.6.2-2，套件摘要與已驗簽的 unstable 索引一致。這項更新不會替換宿主機 Docker 使用的函式庫。
- [XZ 上游公告](https://github.com/tukaani-project/xz/security/advisories) GHSA-vhhh-g38j-pr8q、GHSA-6237-3fq8-r2hg、GHSA-jvh7-x64f-69mg 均列出修復版本 5.8.5。在 Bookworm 重建該版 liblzma、執行上游測試並移除 xz-utils。上述兩個函式庫的十筆 Debian 暫編公告仍列為 Unknown，未豁免。
- [CVE-2026-146838](https://www.cve.org/CVERecord?id=CVE-2026-146838) 涉及 glibc 字元轉換。PostgREST 靜態執行檔含相關函式，衍生映像固定 LC_ALL=C.UTF-8，E1 檢查執行中的容器並拒絕 LOCPATH、GCONV_PATH 或不同的 LC_ALL。此限制只降低特定字元集的暴露風險，仍須更新 glibc 並重建。回復時須同步還原映像設定、執行 ID 及檢查。
- 88 筆命中來自 linux-libc-dev，檔案清單僅包含標頭及共用資料路徑。須另外驗證執行主機的核心與處理器。
- MiniZip 的兩筆命中需核對 [CVE-2023-45853](https://www.cve.org/CVERecord?id=CVE-2023-45853)。工具檢查 zlib 靜態與動態函式庫，要求存在 deflate 且未匯出 zipOpenNewFileInZip 系列符號。
- 其餘需比對 libacl 2.4.0 的上游修復範圍，及 dpkg-source、systemd-homed、infocmp、Archive::Tar 等元件在精簡環境的實際狀態。
- 對 HSEC-2023-0007，工具先從 GHC 靜態庫確認可辨識 Numeric.readFloat，再檢查移除符號前的 PostgREST ELF。若發現該具名符號即停止。此檢查不能排除內聯或其他間接途徑。缺少獨立覆核前，版本比對命中仍阻擋發布。

PR 核准和樣本基準答案逐案覆核分開記錄。簽署工作僅由通過稽核的 main 推送觸發，不能將 PR 的跳過狀態計入已驗簽。若合併前須有 GitHub 簽署證明，需先在受信任的受保護分支部署獨立候選簽署流程，嚴禁對 PR 程式碼開放簽署權限。

### 靜態函式庫與 GoTrue 分支差異

2026-12-22 比對 [libffi 上游公告](https://github.com/libffi/libffi/security/advisories)的 103 筆公開資料，列出的修復版本最晚為 3.8.3。這是公告總數，不能據此推定所有項目都影響 Linux amd64。PostgREST 16.8-maz.2 在隔離建置環境中以固定摘要的 [3.8.3 原始碼](https://github.com/libffi/libffi/releases/tag/v3.8.3) 重建靜態庫，替換前核對 GHC 隨附的 libCffi.a，替換後以 GHC 原有標頭執行呼叫測試。連結清單和靜態庫摘要均須符合鎖定值。回復時同步還原建置腳本、稽核程式、鎖檔與支援矩陣，重新審查舊版公告。

稽核報告的 `linked_debian_findings` 依建置階段套件名稱及版本列出與實際連結檔案相關的公告。同一套件提供多個靜態庫時只列一次。這些項目保留在原始掃描結果中，不重複計數。此比對無法判定特定函式是否可達，另行編譯的 PostgreSQL 與 libffi 也不在 Debian 清單之內。

GoTrue 的本機 godotenv 分支與上游 [v1.5.1](https://github.com/joho/godotenv/tree/3fc4292b58a67b78e1dbb6e47b4879a6cc602ec4) 的差異見 `toolkit/auth-source.json`。分支會保留變數參照原文，不能直接替換成同名上游版本。建置檢查正式 Go 檔案清單與摘要，再執行分支測試。此證據不能取代獨立覆核。

## Sprint 3.4 風險與證據核對

2026-12-22 19:13 UTC 版 Trivy 資料庫將原始映像與編譯階段的 Unknown 分別列為 365 和 353 筆。相較同日 07:12 UTC，新增的 343 筆均來自 linux-libc-dev。Critical、High 數目不變。標頭清單不能證明執行主機的核心安全，主機風險需依部署環境另行核實。

- PostgREST 容器固定 Haskell 堆積上限並核對啟動參數，詳見規格的 PostgREST 執行限制。上限降低記憶體耗盡的影響，不能保證服務不中斷。建置時擷取連結器對同一個 Numeric.o 中 readFloat 和 readHex 的程式碼與資料區段處置，將四筆記錄鎖定於 `numeric.map` 的 SHA-256。只接受前者兩個具名區段被丟棄、後者兩個保留的證據。仍不能排除內聯，因此保留 HSEC-2023-0007。
- GoTrue 稽核重新下載或讀取已鎖定的 Go 漏洞資料庫快照，核對內容摘要、報告數、重複項及模組文字。只有完成核對才寫入 `verified_go_snapshot`。快照截至指定提交，應在升級或公告更新時重核。任何命中、遺漏或下載錯誤都須重新調查。上游查無模組名稱無法證明分支安全。
- 回復須同時還原建置腳本、證據鎖、支援矩陣、映像設定、E1 與稽核檢查，重新評估風險。PR 核准與基準答案覆核仍分開記錄。

## 匯入 main 保護規則

儲存庫管理員可從 Settings → Rules → Rulesets → New ruleset → Import a ruleset 匯入 [main.json](.github/rulesets/main.json)。先檢查是否已有重疊規則，再核對對象為 main、狀態為 Active、無略過者。規則禁止刪除與強制推送，要求至少一位覆核者核准、最新推送由他人核准、舊核准失效、對話已解決、分支同步，以及 GitHub Actions 的 audit 和三個 Python 版本檢查通過。僅將檔案提交到倉庫不會啟用規則。

環境與發布工作依變更路徑觸發。將它們設為每個 PR 都必須回報的狀態前，須先確保所有 PR 都有相應工作，避免純文件 PR 無限等待。發布候選仍須逐項檢查 env-tests、release-acceptance 與可信建置簽署證明。

## 2026-12-24 編譯器與來源覆核

PostgREST 16.8-maz.3 只在拋棄式編譯容器更新 zlib 與 Linux UAPI 標頭。下載時核對 SHA-256。選版時以已鎖定的編譯容器內 Debian 金鑰驗證 trixie 和 sid 的 InRelease 簽章、Packages.xz 摘要與套件摘要。sid 僅用於 linux-libc-dev 標頭，不安裝主機核心。回復時同步還原重建輸入、編譯證據、二進位摘要及支援矩陣，重跑 E1 和稽核。

[逐筆核對表](docs/toolkit/compiler-review.tsv)以 [#208 原始稽核](https://github.com/chinchiang/MultiAgentZeta/actions/runs/51351937966) 的 3 筆 Critical、105 筆 High 與 322 筆 Unknown 為分母。使用 `python3 -I toolkit/tools/compiler_review.py audit.json compiler.json debian.json` 重算，第二個輸入為本機 `compiler_scan` 的原始紀錄，第三個為 [Debian 公告快照](https://security-tracker.debian.org/tracker/data/json)。表首列出三份輸入摘要。每列保留原始嚴重度、重新掃描結果、來源套件與實際連結檔案。比較欄用 dpkg 版本規則對照 Debian sid 的來源修補版本，跨發行版比較不能證明修補適用性。未命中也不能據以核准例外。

- [CVE-2026-143060](https://security-tracker.debian.org/tracker/CVE-2026-143060) 涉及核心 ksmbd。標頭包清單僅容許 UAPI、include 與共用資料目錄，仍需另查執行主機核心。
- [CVE-2023-45853](https://security-tracker.debian.org/tracker/CVE-2023-45853) 涉及 MiniZip。兩個 zlib 套件均來自 trixie，並保留動態與靜態符號檢查。Bookworm 掃描器仍列出上述三筆時，維持阻擋。
- 逐一核對 13 個靜態庫的來源版本與摘要。9 個以 Debian 套件比對，另 4 個比對 [PostgreSQL 15](https://www.postgresql.org/support/security/15/) 和 [libffi](https://github.com/libffi/libffi/security/advisories) 的修補版本。基準公告 ID 與修補版本見 `toolkit/rebuild/native-fixes.json`。線上資料缺頁、舊紀錄消失、格式改變或新增未修補公告均須覆核。靜態執行檔的 Syft 清單與 Trivy 公告結果仍需分開檢查。
- [HSEC-2023-0007](https://haskell.github.io/security-advisories/advisory/HSEC-2023-0007.html) 追加檢查 PostgREST 與鎖定的 Hackage 套件中 .hs、.lhs、.hsc 檔案。出現 readFloat 識別字即停止重建。這不涵蓋 GHC 預編譯套件內聯與生成程式碼，保留版本命中。
- Auth 的 godotenv 本機版本取自排序後、無空白的三份生產檔案摘要 JSON 的 SHA-256。另核對 Go 執行檔內的替換路徑、來源提交和執行檔摘要。上游 v1.5.1 僅用來比對差異。保留分支特有公告的覆核缺口。

此次表內的 430 筆由同一套規則逐筆分類。Critical 3 筆均達到或高於參考修補版。High 有 88 筆達到或高於、11 筆低於、6 筆無法比對。Unknown 依序為 315、3、4 筆。使用 2026-12-23 19:14 UTC 的 Trivy 資料庫重掃新編譯環境，仍列 3 筆 Critical、117 筆 High、296 筆 Unknown。公告與嚴重度會變動，重掃總數與原始清單的比較分母不同。

CI 的 `audit.json` 包含多個檢查。以 `jq '.checks[] | select(.target | startswith("postgrest-compiler@")) | del(.target)' audit.json > compiler.json` 取出待比對的編譯器紀錄。重算時以同一次提交的鎖定檔與證據為準，使用新下載的 Debian 公告時另存結果與摘要，保留歷史表。

## 2026-12-24 發行版與適用性核實

[逐筆適用性紀錄](toolkit/rebuild/applicability.json)列出上一輪選出的三筆 Critical、14 筆低於參考版和 10 筆缺修補版的項目。每筆綁定套件、版本、公告、發行版及編譯證據。發行版結論與掃描器嚴重度分開保存。更換編譯器、套件版本或鎖定證據後必須重新核對。程式不自動核准風險例外。

### 三筆 Critical

- [CVE-2023-45853](https://security-tracker.debian.org/tracker/CVE-2023-45853) 的 zlib1g 和 zlib1g-dev 來自 Debian trixie 的簽章套件索引。安裝版 `1:1.3.dfsg+really1.3.1-1+deb13u1` 在該發行版列為已修補。動態、靜態庫均有 deflate，沒有 MiniZip 的目標匯出符號。只有開發套件的 libz.a 進入連結清單。
- [CVE-2026-143060](https://security-tracker.debian.org/tracker/CVE-2026-143060) 的 linux-libc-dev 來自 Debian sid，7.3.11-1 已高於該發行版的 7.3.7-1 修補版。安裝清單只有 UAPI 標頭與共用資料，沒有 ksmbd 核心實作。此結論只針對編譯容器。主機核心需另外驗證。
- Trivy 採用編譯容器的 Debian 12 套件資料。三筆原始結果與實際來源套件的適用性差異保留於 audit.json。這些註記不會改動發布決策。

### 另 24 筆

| 項目 | 筆數 | 核對結果與剩餘工作 |
|---|---:|---|
| linux-libc-dev | 7 | 查無 sid 修補版。容器只有標頭，另查部署主機核心。 |
| dpkg、systemd、ncurses、Perl | 6 | 建置檢查確認 dpkg-source、systemd-homed、infocmp、Archive::Tar 不在編譯階段。保留套件命中，限制結論於已檢查的工具。 |
| libacl1、liblzma5 | 4 | 已用上游 [ACL 2.4.0](https://security-tracker.debian.org/tracker/CVE-2026-54369) 和 [XZ 5.8.5](https://security-tracker.debian.org/tracker/TEMP-0000000-071C74) 重建。自訂修訂號低於 Debian 的 -1。比對 [ACL 來源描述](https://deb.debian.org/debian/pool/main/a/acl/acl_2.4.0-1.dsc)及 [XZ 來源描述](https://deb.debian.org/debian/pool/main/x/xz-utils/xz-utils_5.8.5-2.dsc)，上游封包 SHA-256 相同。核對 Debian 修補封包摘要與 series 後，差異限於範例 Makefile、getfacl 工具及 cgroup 測試。未驗證發行版二進位等價性，保留命中。 |
| glibc | 4 | [CVE-2026-146838](https://security-tracker.debian.org/tracker/CVE-2026-146838) 在 Bookworm 仍開放。C.UTF-8 與環境變數限制只是緩解，待可用的修補套件再重建。 |
| OpenSSL | 3 | [CVE-2026-120664](https://security-tracker.debian.org/tracker/CVE-2026-120664) 仍無發行版修補版。核對鎖定 PostgreSQL 15.20 的 src/interfaces/libpq/fe-secure-openssl.c，verify_cb 回傳原始驗證結果，不無條件接受錯誤。建置核對該檔案摘要與連結符號。此觀察無法涵蓋所有靜態呼叫者。 |

### PostgREST 及 Auth

Syft 在鎖定的 PostgREST 基底層辨識到 Nix OpenSSL 的 etc 輸出。核對該層檔案清單後，除被取代的執行檔外，只有 ct_log_list.cnf、openssl.cnf 和各自的 .dist 檔。實際靜態連結的程式庫由建置證據辨識。保留原始映像 SBOM 與空掃描結果。另由已鎖定的 dpkg 紀錄產生 `rest-linked.cdx.json`，保留來源套件、版本與 epoch。稽核核對其公告和直接掃描的套件、版本、編號、嚴重度及重複次數。另列 HSEC 與來源套件公告。編譯器及執行檔共用的命中不得重複加總。

[HSEC-2023-0007](https://haskell.github.io/security-advisories/advisory/HSEC-2023-0007.html) 的 readFloat 在預編譯 GHC 介面中確有可內聯的展開式。建置先檢查原始碼，再檢查 GHC 套件及應用程式介面、連結圖及移除符號前的執行檔。預編譯套件中只有 base 的 Numeric 與 ghc-internal 的 GHC.Internal.Numeric 介面命中。另有 27 個相依套件介面出現該名稱，包含可能的重新匯出。建置逐項核對套件、版本與模組清單，任何增減或 PostgREST 自身命中都會停止重建。名稱檢查不能證明所有最佳化後的執行路徑都不受影響，保留 High 與堆積限制。

Auth 分支的正式程式碼已逐檔比對 [godotenv v1.5.1](https://github.com/joho/godotenv/tree/3fc4292b58a67b78e1dbb6e47b4879a6cc602ec4) 和 [固定 Auth 提交](https://github.com/supabase/auth/tree/2732acc2ae3ded09b71f5964decc631b8a2fe6bb/internal/forks/godotenv)。godotenv.go 不變，go.mod 更新 Go 版本，parser.go 移除從已解析變數表替換值的分支。使用合成資料驗證 Parse 對不同引號及變數參照的處理、Load 保留既有值、Overload 覆蓋及單檔解析錯誤不部分生效。Overload 仍可修改程序環境，僅允許控制區信任的設定檔。測試不證明外部檔案可信，也不代替獨立人工覆核。

### 最佳化前的檢查與剩餘風險

建置時以固定 GHC 編譯一個引用 Numeric.readFloat 的對照模組，要求在簡化前的 Core 中可見該名稱。移出對照輸出後，逐次分開收集編譯輸出，檢查名稱、核對介面檔名及重複次數，鎖定排序後清單的 SHA-256。首次量測有 2,161 份輸出，無該識別字。檔名可能重複，這項檢查無法保證一對一對應，亦未重新編譯 GHC 自帶套件。保留 HSEC 的 High 及堆積限制。

移除符號前核實執行檔含 wcrtomb、wcsrtombs 和 X509v3_addr_validate_path。glibc 與 OpenSSL 不得依缺少符號排除。現有 E1 控制核對 LC_ALL 並拒絕 LOCPATH、GCONV_PATH 覆寫。發行版核准限於上列三筆有明確修補版本的 Critical，操作與信任邊界見[供應鏈政策](docs/toolkit/supply-chain-policy.md)。
