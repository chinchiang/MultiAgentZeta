# E1 映像公告核對紀錄

## 整合候選映像

以 [支援矩陣](../../toolkit/support-matrix.json) 的來源摘要、修補層與執行映像 ID 為準。2026-12-23 核對四個標籤的登錄庫索引，均與矩陣一致。PostgREST 更新至 v16.8，GoTrue 和 PostgREST 使用固定來源重建，建置映像改由 Alpine 加入安全更新。Kong 的相容層負責範本與連線數，通訊端限制負責阻擋非預期映像與停用請求除錯。

下列原始映像的 5 筆 High 和 2 個公告缺口屬歷史基線。每次須依整合稽核的 audit/audit.json 和 advisory-summary.json 核對重建後狀態，另列編譯器與靜態連結元件，未評估仍阻擋發布。

## 歷史紀錄，2026-12-23 三個服務換版

依 [支援矩陣](../../toolkit/support-matrix.json)的來源及映像索引摘要核對 Linux amd64。使用與前次相同的 Syft 1.58.0、Trivy 0.77.0 與 2026-12-23T01:45:15Z 公告庫。以下是新版狀態，後面的歷史表保留換版前的逐筆判斷。以服務、套件及公告編號為比對鍵。

| 服務 | 先前版本 | 新版本 | 新基底 | High 變化 |
| --- | --- | --- | --- | --- |
| Kong | 2.8.5-alpine | 3.9.5-ubuntu | Ubuntu 24.04 | 2 → 0 |
| db | 17.11.0.006 | 17.12.0.012 | Alpine 3.23.8 | 34 → 3 |
| auth | v2.197.0 | v2.200.0 | Alpine 3.25.1 | 21 → 2 |

- [Docker 官方 Kong 映像](https://github.com/docker-library/official-images/blob/master/library/kong)先改由 public.ecr.aws/docker/library/kong 取得，後依 #207 改為 registry-1.docker.io/library/kong:3.9.5（以支援矩陣為準）。[Ubuntu 24.04](https://ubuntu.com/about/release-cycle)仍在常規支援期。作業系統公告比對範圍不涵蓋全部 Kong 和 Lua 程式碼。
- db 已無 /usr/local/bin/gosu，執行路徑查無 gosu。APK 與 SBOM 皆列 su-exec 0.3-r0。先前 gosu 的 28 筆 Go 標準庫公告未再命中。PostgreSQL 保留主版本 17。
- auth 的 Go 標準庫為 1.27.5。前次的 Unknown 未再命中。公告消失時仍保存原始證據，不據此推論每個功能都安全。
- 三者重掃無 Critical，原有 57 筆 High 中 52 筆未再命中。下列 5 筆均阻擋發布，沒有核准例外。PostgREST 與獨立 BusyBox 建置映像尚缺完整覆蓋，維持未評估。

| 服務 | 元件 | 公告 | 目前版本 | 同分支公告修補版或處置 |
| --- | --- | --- | --- | --- |
| db | busybox | CVE-2026-124747 | 1.37.0-r30 | 1.37.0-r34 |
| db | busybox | CVE-2026-140044 | 1.37.0-r30 | 1.37.0-r31 |
| db | busybox | CVE-2026-38754 | 1.37.0-r30 | 1.37.0-r32 |
| auth | busybox | CVE-2026-124747 | 1.38.0-r9 | 1.38.0-r12 |
| auth | github.com/jackc/pgproto3/v2 | CVE-2026-32286 | v2.3.3 | 公告未列修補版，需上游處置或可稽核的適用性證據 |

### 相容性及回復

CLI 2.122.0 的內建標籤用來辨認服務。控制區按服務限制儲存庫，直接以支援矩陣摘要下載，將 CLI 的映像查詢與建立請求對應至同一個已驗證識別碼。CLI 的 [Kong 啟動範本](https://github.com/supabase/cli/blob/v2.122.0/apps/cli/src/commands/start/services/kong.service.ts)和重置後的 reload 都使用 Kong 使用者可寫入的目錄。保留原有 TLS 路徑及郵件範本服務，納入 [Kong 3 的 nginx 設定](https://github.com/Kong/kong/blob/3.9.5/kong/templates/nginx.lua)所需的 LMDB 設定，提高 worker_connections 至 1024，關閉會記錄權杖的請求除錯。重驗時核對健康檢查、登入、資料授權、重置後的路由、觀測者權限、服務日誌與最終清理。

回復須在獨立目錄同時還原支援矩陣、toolkit/e1.py、toolkit/image_guard.py 及對應測試。先清理目前的樣本環境，使用合成資料重新啟動和重置，核對種子及實際執行的映像摘要。舊映像僅供診斷，仍有發布阻擋。

## 歷史紀錄，Kong 2.8.1 更新至 2.8.5-alpine

2026-12-23，Linux amd64。依 TK-SUP-002 核對支援矩陣。Syft 1.58.0 產生 CycloneDX，Trivy 0.77.0 使用 2026-12-23T01:45:15Z 的公告庫。每筆以映像、套件及公告編號辨識，同一公告出現在不同套件時各列一筆。原始掃描及重掃摘要供封存核對，重新產生時路徑與時間戳可能不同。

| 映像 | 索引摘要 | 公告 JSON 的 SHA-256 |
| --- | --- | --- |
| kong 舊版 | sha256:1b53405d8680a09d6f44494b7990bf7da2ea43f84a258c59717d4539abf09f6d | 1382af6b69aa3d27286dceb6a35c0928bb6507ad9e18f0c9821af6af2cc4f411 |
| kong | sha256:d6c3948889ccd6966101922d9733330ae01d83b91101e26b34c53b7bf07c6092 | f902597d9a8e78fb80d53f8f66858396246b6c1583c8e5308df179dbcab792fe |
| auth | sha256:1736a63078f5922b198c4cbe50f80ab9a2d3b54fe8b7b6cfb2e9dc5dbbc12c6b | aec0a538afe336520534e7f916d0c252d5e7deec58a146d19d22bc1b235a1b56 |
| db | sha256:c141fd17ac6a76c4323e90b3aee8ff1a23d2e89e547c2b963cfadc309c079cc2 | c201a4b83989cb10ef6df2a253c8ea655c9634278dc5a4c725c289d9a98f6938 |
| rest | sha256:1347d7552b88f17832912c06afbf7c43209af6eeeb60834b04aae12c9bd9d5cc | d785a7c83c6572e2576b1145da88d84945dd7cc0e958106cd24b18db10134aa0 |
| busybox | sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec | f41d9ac64daa18b3100d5882ccc6add12e064e4344a7006a6d1513ba178d97e3 |

## 處置判斷

以下是換版前（Kong 2.8.x、PostgREST 16.5、獨立 BusyBox 1.37.0 建置映像）的歷史紀錄；現行映像以[支援矩陣](../../toolkit/support-matrix.json)與整合稽核結果為準。

- Kong 2.8.1 改為同一登錄庫的 2.8.5-alpine。原 Git 2.36.2-r0 的[兩筆 Critical](https://github.blog/open-source/git/git-security-vulnerabilities-announced-2/) 已隨套件移除。覆核新映像時比對 APK 安裝清單、SBOM 和重掃結果。另有 14 筆 High 未再命中，1 筆持續命中，1 筆新增。Alpine 3.18.9 [已超出常規支援期](https://alpinelinux.org/releases/)，Trivy 標示 EOSL。需要改用仍受維護的基底，重新驗證閘道設定、健康檢查、身分驗證與重置。
- auth 的 Go 套件定位於 `/usr/local/bin/auth`，處理測試登入。優先核對實際啟用的驗證、HTTP 與資料庫路徑。db 的 Go 標準庫定位於 `/usr/local/bin/gosu`，不能據此推斷 PostgreSQL 服務使用相關功能。需取得上游建置與函式引用證據，或換用重建映像。Alpine 套件按各映像分支的修補版處理。
- 兩次共用的 auth、db 摘要和公告鍵相同。沒有取得發行方額外回補證明、可排除的執行路徑證明或獨立例外核准。全部仍命中的 57 筆 High 與 1 筆 Unknown 均阻擋發布。修補欄依命中時的分支列示，舊分支的版本門檻不能直接套用於新分支。未再命中只表示這組套件與公告的變化。
- 依[供應鏈政策](supply-chain-policy.md)重新比對每次換版。先處理支援期限及無修補版的元件，更新後保留新舊摘要、映像清單和 E1 結果。未核准任何例外。

## 逐筆比對

以下是換版前（Kong 2.8.x、PostgREST 16.5、獨立 BusyBox 1.37.0 建置映像）的歷史紀錄；現行映像以[支援矩陣](../../toolkit/support-matrix.json)與整合稽核結果為準。

| 映像 | 嚴重度 | 公告 | 套件 | 原版 → 現版 | 公告修補版 | 重掃 | 依據或待核對功能 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| kong | HIGH | CVE-2022-43680 | expat | 2.4.9-r0 → — | 2.5.0-r0 | 未再命中 | APK 未列 expat，清單已無此命中 |
| kong | HIGH | CVE-2023-52425 | expat | 2.4.9-r0 → — | 2.6.0-r0 | 未再命中 | APK 未列 expat，清單已無此命中 |
| kong | HIGH | CVE-2024-28757 | expat | 2.4.9-r0 → — | 2.6.2-r0 | 未再命中 | APK 未列 expat，清單已無此命中 |
| kong | CRITICAL | CVE-2022-23521 | git | 2.36.2-r0 → — | 2.36.4-r0 | 未再命中 | APK 與 SBOM 均無 Git 套件 |
| kong | CRITICAL | CVE-2022-41903 | git | 2.36.2-r0 → — | 2.36.4-r0 | 未再命中 | APK 與 SBOM 均無 Git 套件 |
| kong | HIGH | CVE-2022-39260 | git | 2.36.2-r0 → — | 2.36.3-r0 | 未再命中 | APK 與 SBOM 均無 Git 套件 |
| kong | HIGH | CVE-2023-23946 | git | 2.36.2-r0 → — | 2.36.5-r0 | 未再命中 | APK 與 SBOM 均無 Git 套件 |
| kong | HIGH | CVE-2023-25652 | git | 2.36.2-r0 → — | 2.36.6-r0 | 未再命中 | APK 與 SBOM 均無 Git 套件 |
| kong | HIGH | CVE-2023-29007 | git | 2.36.2-r0 → — | 2.36.6-r0 | 未再命中 | APK 與 SBOM 均無 Git 套件 |
| kong | HIGH | CVE-2023-2603 | libcap | 2.64-r0 → 2.69-r0 | 2.64-r1 | 未再命中 | 更新至 2.69-r0 |
| kong | HIGH | CVE-2025-26519 | musl | 1.2.3-r0 → 1.2.4-r2 | 1.2.4-r3 | 持續阻擋 | musl 字元集轉換，須換受維護基底 |
| kong | HIGH | CVE-2022-4450 | openssl | 1.1.1q-r0 → 3.1.7-r0 | 1.1.1t-r0 | 未再命中 | 切換至 3.1.7-r0，另查新分支 |
| kong | HIGH | CVE-2023-0215 | openssl | 1.1.1q-r0 → 3.1.7-r0 | 1.1.1t-r0 | 未再命中 | 切換至 3.1.7-r0，另查新分支 |
| kong | HIGH | CVE-2023-0286 | openssl | 1.1.1q-r0 → 3.1.7-r0 | 1.1.1t-r0 | 未再命中 | 切換至 3.1.7-r0，另查新分支 |
| kong | HIGH | CVE-2023-0464 | openssl | 1.1.1q-r0 → 3.1.7-r0 | 1.1.1t-r1 | 未再命中 | 切換至 3.1.7-r0，另查新分支 |
| kong | HIGH | CVE-2022-41409 | pcre2 | 10.40-r0 → — | 10.42-r0 | 未再命中 | 只有 pcre 8.45-r3，未列 pcre2 |
| kong | HIGH | CVE-2023-47038 | perl | 5.34.1-r0 → 5.36.2-r0 | 5.34.2-r0 | 未再命中 | 更新至 5.36.2-r0，另見新增公告 |
| auth | HIGH | CVE-2026-124747 | busybox | 1.37.0-r31 → 1.37.0-r31 | 1.37.0-r35 | 持續阻擋 | wget 的 FTP 續傳，需基底回補證據 |
| auth | HIGH | CVE-2026-140044 | busybox | 1.37.0-r31 → 1.37.0-r31 | 1.37.0-r32 | 持續阻擋 | httpd 的網站根目錄，需基底回補證據 |
| auth | HIGH | CVE-2026-38754 | busybox | 1.37.0-r31 → 1.37.0-r31 | 1.37.0-r33 | 持續阻擋 | shell 欄位分隔，需基底回補證據 |
| auth | HIGH | CVE-2026-107891 | musl | 1.2.6-r2 → 1.2.6-r2 | 1.2.6-r3 | 持續阻擋 | musl 正規表示式編譯，需基底回補證據 |
| auth | HIGH | CVE-2026-85091 | zlib | 1.3.2-r0 → 1.3.2-r0 | 1.3.2-r1 | 持續阻擋 | zlib 壓縮輸出，需基底回補證據 |
| auth | HIGH | CVE-2026-116587 | github.com/go-jose/go-jose/v4 | v4.1.4 → v4.1.4 | 4.1.6 | 持續阻擋 | JOSE 金鑰處理，需核對 auth 實際呼叫 |
| auth | HIGH | CVE-2026-32286 | github.com/jackc/pgproto3/v2 | v2.3.3 → v2.3.3 | 未列 | 持續阻擋 | PostgreSQL 通訊協定，未列修補版，需上游處置 |
| auth | UNKNOWN | GO-2026-5932 | golang.org/x/crypto | v0.55.0 → v0.55.0 | 0.58.1-0.20261009181718-2f1f834330b2 | 持續阻擋 | OpenPGP 維護狀態，待確認 auth 功能是否啟用 |
| auth | HIGH | CVE-2026-78661 | golang.org/x/net | v0.57.0 → v0.57.0 | 0.62.0 | 持續阻擋 | HTML 解析，待確認 auth 功能是否啟用 |
| auth | HIGH | CVE-2026-78669 | golang.org/x/net | v0.57.0 → v0.57.0 | 0.60.0 | 持續阻擋 | HTTP/2 連線，待確認 auth 功能是否啟用 |
| auth | HIGH | CVE-2026-97044 | golang.org/x/net | v0.57.0 → v0.57.0 | 0.64.0 | 持續阻擋 | DNS 標籤長度，待確認 auth 功能是否啟用 |
| auth | HIGH | CVE-2026-84304 | google.golang.org/grpc | v1.82.1 → v1.82.1 | 1.83.1 | 持續阻擋 | gRPC 資料框，待確認 auth 功能是否啟用 |
| auth | HIGH | CVE-2026-84445 | google.golang.org/grpc | v1.82.1 → v1.82.1 | 1.82.2, 1.83.2, 1.84.0-dev.0.20260825144003-d5a41119e0e3, 1.85.0-dev.0.20260825072537-93e31b48545e | 持續阻擋 | gRPC 請求，待確認 auth 功能是否啟用 |
| auth | HIGH | CVE-2026-111943 | stdlib | 1.27.0 → 1.27.0 | 1.26.10, 1.27.3 | 持續阻擋 | X.509 中繼憑證信任，需核對 auth 實際呼叫 |
| auth | HIGH | CVE-2026-78667 | stdlib | 1.27.0 → 1.27.0 | 1.26.9, 1.27.2 | 持續阻擋 | HTTP Range，需核對 auth 實際呼叫 |
| auth | HIGH | CVE-2026-78669 | stdlib | 1.27.0 → 1.27.0 | 1.26.9, 1.27.2 | 持續阻擋 | HTTP/2 連線，需核對 auth 實際呼叫 |
| auth | HIGH | CVE-2026-97031 | stdlib | 1.27.0 → 1.27.0 | 1.26.9, 1.27.2 | 持續阻擋 | TLS ECH，需核對 auth 實際呼叫 |
| auth | HIGH | CVE-2026-97044 | stdlib | 1.27.0 → 1.27.0 | 1.26.12, 1.27.5 | 持續阻擋 | DNS 標籤長度，需核對 auth 實際呼叫 |
| auth | HIGH | CVE-2026-97048 | stdlib | 1.27.0 → 1.27.0 | 1.26.12, 1.27.5 | 持續阻擋 | MIME 型別與附件欄位，需核對 auth 實際呼叫 |
| auth | HIGH | CVE-2026-97049 | stdlib | 1.27.0 → 1.27.0 | 1.26.12, 1.27.5 | 持續阻擋 | 附件檔名處理，需核對 auth 實際呼叫 |
| auth | HIGH | CVE-2026-97050 | stdlib | 1.27.0 → 1.27.0 | 1.27.5 | 持續阻擋 | JSON 舊版錯誤語意，需核對 auth 實際呼叫 |
| auth | HIGH | CVE-2026-97053 | stdlib | 1.27.0 → 1.27.0 | 1.26.12, 1.27.5 | 持續阻擋 | HTTPS 代理，需核對 auth 實際呼叫 |
| db | HIGH | CVE-2026-124747 | busybox | 1.37.0-r30 → 1.37.0-r30 | 1.37.0-r34 | 持續阻擋 | wget 的 FTP 續傳，需基底回補證據 |
| db | HIGH | CVE-2026-140044 | busybox | 1.37.0-r30 → 1.37.0-r30 | 1.37.0-r31 | 持續阻擋 | httpd 的網站根目錄，需基底回補證據 |
| db | HIGH | CVE-2026-38754 | busybox | 1.37.0-r30 → 1.37.0-r30 | 1.37.0-r32 | 持續阻擋 | shell 欄位分隔，需基底回補證據 |
| db | HIGH | CVE-2026-92392 | curl | 8.22.0-r0 → 8.22.0-r0 | 8.23.0-r0 | 持續阻擋 | curl 的 HTTP/2 上傳，需基底回補證據 |
| db | HIGH | CVE-2026-107891 | musl | 1.2.5-r23 → 1.2.5-r23 | 1.2.5-r24 | 持續阻擋 | musl 正規表示式編譯，需基底回補證據 |
| db | HIGH | CVE-2026-85091 | zlib | 1.3.2-r0 → 1.3.2-r0 | 1.3.2-r1 | 持續阻擋 | zlib 壓縮輸出，需基底回補證據 |
| db | HIGH | CVE-2026-111943 | stdlib | 1.26.1 → 1.26.1 | 1.26.10, 1.27.3 | 持續阻擋 | X.509 中繼憑證信任，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-27145 | stdlib | 1.26.1 → 1.26.1 | 1.25.11, 1.26.4 | 持續阻擋 | X.509 憑證處理成本，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-32280 | stdlib | 1.26.1 → 1.26.1 | 1.25.9, 1.26.2 | 持續阻擋 | TLS 憑證驗證，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-32281 | stdlib | 1.26.1 → 1.26.1 | 1.25.9, 1.26.2 | 持續阻擋 | X.509 驗證成本，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-32283 | stdlib | 1.26.1 → 1.26.1 | 1.25.9, 1.26.2 | 持續阻擋 | TLS 1.3 金鑰更新，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-33810 | stdlib | 1.26.1 → 1.26.1 | 1.26.2 | 持續阻擋 | X.509 驗證條件，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-33811 | stdlib | 1.26.1 → 1.26.1 | 1.25.10, 1.26.3 | 持續阻擋 | DNS 別名查詢，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-33814 | stdlib | 1.26.1 → 1.26.1 | 1.25.10, 1.26.3 | 持續阻擋 | HTTP/2 處理，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-33818 | stdlib | 1.26.1 → 1.26.1 | 1.25.13, 1.26.6, 1.27.0-rc.3 | 持續阻擋 | ASN.1 遞迴，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-39820 | stdlib | 1.26.1 → 1.26.1 | 1.25.10, 1.26.3 | 持續阻擋 | 郵件地址解析，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-39821 | stdlib | 1.26.1 → 1.26.1 | 1.25.13, 1.26.6, 1.27.0-rc.3 | 持續阻擋 | IDNA 網域處理，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-39822 | stdlib | 1.26.1 → 1.26.1 | 1.25.12, 1.26.5, 1.27.0-rc.2 | 持續阻擋 | os.Root 路徑處理，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-39836 | stdlib | 1.26.1 → 1.26.1 | 1.25.10, 1.26.3 | 持續阻擋 | 網路名稱解析，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-42499 | stdlib | 1.26.1 → 1.26.1 | 1.25.10, 1.26.3 | 持續阻擋 | 郵件地址處理成本，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-42504 | stdlib | 1.26.1 → 1.26.1 | 1.25.11, 1.26.4 | 持續阻擋 | MIME 標頭，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-46600 | stdlib | 1.26.1 → 1.26.1 | 1.26.6, 1.27.0-rc.3 | 持續阻擋 | DNS 訊息，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-56853 | stdlib | 1.26.1 → 1.26.1 | 1.25.13, 1.26.6, 1.27.0-rc.3 | 持續阻擋 | 明文 HTTP/2，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-56858 | stdlib | 1.26.1 → 1.26.1 | 1.25.13, 1.26.6, 1.27.0-rc.3 | 持續阻擋 | HTML 範本，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-56859 | stdlib | 1.26.1 → 1.26.1 | 1.25.13, 1.26.6, 1.27.0-rc.3 | 持續阻擋 | XML 遞迴，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-56860 | stdlib | 1.26.1 → 1.26.1 | 1.25.13, 1.26.6, 1.27.0-rc.3 | 持續阻擋 | URL 解析成本，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-56862 | stdlib | 1.26.1 → 1.26.1 | 1.25.13, 1.26.6, 1.27.0-rc.3 | 持續阻擋 | TLS 金鑰更新等待，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-78667 | stdlib | 1.26.1 → 1.26.1 | 1.26.9, 1.27.2 | 持續阻擋 | HTTP Range，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-78669 | stdlib | 1.26.1 → 1.26.1 | 1.26.9, 1.27.2 | 持續阻擋 | HTTP/2 連線，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-97031 | stdlib | 1.26.1 → 1.26.1 | 1.26.9, 1.27.2 | 持續阻擋 | TLS ECH，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-97044 | stdlib | 1.26.1 → 1.26.1 | 1.26.12, 1.27.5 | 持續阻擋 | DNS 標籤長度，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-97048 | stdlib | 1.26.1 → 1.26.1 | 1.26.12, 1.27.5 | 持續阻擋 | MIME 型別與附件欄位，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-97049 | stdlib | 1.26.1 → 1.26.1 | 1.26.12, 1.27.5 | 持續阻擋 | 附件檔名處理，待確認 gosu 是否引用 |
| db | HIGH | CVE-2026-97053 | stdlib | 1.26.1 → 1.26.1 | 1.26.12, 1.27.5 | 持續阻擋 | HTTPS 代理，待確認 gosu 是否引用 |
| kong | HIGH | CVE-2024-56406 | perl | — → 5.36.2-r0 | 5.36.2-r1 | 新增阻擋 | Perl 字元轉換，須換受維護基底 |

## 兩個沒有 Trivy 結果的映像

以下是換版前（Kong 2.8.x、PostgREST 16.5、獨立 BusyBox 1.37.0 建置映像）的歷史紀錄；現行映像以[支援矩陣](../../toolkit/support-matrix.json)與整合稽核結果為準。

**PostgREST** 的 `/bin/postgrest --version` 回報 16.5。SBOM 只有 Nix 的 openssl-static-x86_64-unknown-linux-musl 3.6.3，缺少應用程式及完整靜態相依清單。[專案公開公告](https://github.com/PostgREST/postgrest/security/advisories)查詢回傳空陣列。[OpenSSL 3.6 公告](https://openssl-library.org/news/vulnerabilities-3.6/) 中有下列涵蓋 3.6.3 的版本區間。這些是版本候選，尚無法確認實際連結或回補。須取得建置清單與修補證明並重掃，保留阻擋。

- 3.6.4 修正的 11 筆為CVE-2026-75803、CVE-2026-14457、CVE-2026-18798、CVE-2026-54874、CVE-2026-63072、CVE-2026-63073、CVE-2026-63074、CVE-2026-63075、CVE-2026-63076、CVE-2026-14456、CVE-2026-54876。
- 3.6.5 修正的 13 筆為CVE-2026-35189、CVE-2026-35191、CVE-2026-42772、CVE-2026-54872、CVE-2026-54873、CVE-2026-54875、CVE-2026-72897、CVE-2026-75804、CVE-2026-75805、CVE-2026-75806、CVE-2026-77696、CVE-2026-84782、CVE-2026-84784。

**BusyBox** 建置映像的清單識別 1.37.0。以唯讀、無網路容器執行 `/bin/busybox --list` 確認含 ash、wget、httpd、tar。建置會執行 shell，網路隔離仍須配合套件更新。對照[上游修訂](https://busybox.net/news.html)的封存處理變更及[修補清單](https://busybox.net/downloads/fixes-1.37.0/)，並追蹤表中的三筆 BusyBox 公告。獨立映像缺少 Alpine 修訂號，不能沿用 auth、db 的套件判定。須補上建置設定、補丁來源及對應的公告比對，保留阻擋。
