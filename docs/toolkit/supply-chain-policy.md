# 供應鏈檢查與回復

本頁說明如何取得 `TK-SUP-002` 的證據。安裝及 E1 步驟見[安全基線](security-baseline.md)。

## 重現

在乾淨的 Linux x86_64 簽出目錄執行。工作目錄含未提交檔案時，提交值只代表基底，須連同來源清單核對。

```sh
bash toolkit/tools/install.sh
.venv/bin/python -I toolkit/tools/rebuild_services.py
bash toolkit/tools/supply-chain.sh scratch/evidence --images
(cd scratch/evidence && sha256sum --check evidence.sha256)
```

重建與稽核使用 Docker 傳統儲存模式（overlay2）。第三步會連線下載已固定的 Trivy、Syft、Gitleaks、公告資料庫和支援矩陣指定的五個映像。重建使用已固定的工具與原始碼。稽核會在隔離容器內離線安裝已核對的安全套件。Trivy 直接掃描基底與修補後的映像，Syft 讀取同一份已核對的修補映像封存檔，再以 Trivy 比對其 SBOM。兩條路徑任一失敗均受阻。來源掃描包括 Git 追蹤的檔案與工具、Rust、文件和 CI 目錄中未被忽略的新檔。Gitleaks 檢查本次工作樹，不涵蓋歷史提交。測試樣本例外只接受相同檔案、規則和完整命中行段的摘要。新增例外需逐一確認內容為合成資料並經程式碼審查，不得排除整個測試目錄。

| 證據 | 使用方式 |
| --- | --- |
| base-commit、source.sha256 | 核對基底及輸入檔內容 |
| tools.sha256、inventory.json | 核對下載來源、工具版本、映像、Python 鎖定檔、Cargo.lock、CI 動作及規則 |
| secrets.json | 逐筆核對已遮罩的機密命中 |
| *.cdx.json | 來源與各映像的 CycloneDX 清單，對照 Python 套件及外部 Cargo 相依套件 |
| trivy-db.json、*-advisories.json | 區分工具失敗、無可用結果、已比對且無命中、已比對且有公告 |
| advisory-summary.json | 各元件的公告筆數與未評估項目。同一公告可能影響多個套件 |
| evidence.sha256 | 偵測封存後的變動。摘要檔本身仍須由受信任的建置程序簽署 |

## 處置

完整性錯誤、缺 SBOM、必要元件未評估、Critical、High 或未知嚴重度均阻擋發布。目前無自動放行 High 的途徑。Medium 由維護者分派修補期限，Low 於例行維護處理。逐筆記錄元件、映像摘要、公告編號、套件版本、發行版回補紀錄、實際用途、處置與重新驗證結果。無法判定時保留阻擋。例外提案另記提出者、獨立核准者、緩解措施與到期日。到期或元件變更後重新審查。

更新時先在獨立工作目錄核對上游發行來源與摘要，連同鎖定檔、支援矩陣、CLI 相容性和變更紀錄一起審查。依序重跑乾淨安裝、快速測試、Rust、E1 和供應鏈檢查。若更新失敗，還原同一組變更，重建虛擬環境並重新核對映像；舊版本仍有阻擋公告時繼續暫停發布。

[映像公告核對紀錄](image-advisories.md)列出 Kong 換版前後、auth、db 和缺少完整公告結果的映像。映像 SBOM 的儲存庫與執行映像 ID 須符合清單。audit 子目錄包含直接稽核、建置來源與完整清單，詳見 [SECURITY.md](../../SECURITY.md)。Trivy 標記作業系統結束支援時，無法以未命中公告證明已完整評估，仍阻擋發布。

## 發行版適用性與獨立簽署

直接稽核與靜態連結 SBOM 都保留原始嚴重度。只有編譯器內的 linux-libc-dev、zlib1g、zlib1g-dev 三筆指定公告可依獨立簽署的已修補判定解除阻擋。靜態連結結果僅採用通過交叉核對的同一筆命中。原始映像、主機核心、其他版本、High、Unknown 和完整性缺口均不適用。未簽署時維持原判。已核准項目另記 verified_fixed，保留簽署者、期限、標的及決定摘要。

控制區在受保護的 Linux 主機管理 /etc/multiagentzeta/reviews，僅管理員可寫。不得讓 PR 或受測程式提供信任設定。registry.json 的 authors 將每個 subject 摘要對應到完整的作者平台數字 ID 陣列。reviewers 以平台數字 ID 字串為鍵，值含 key 和 roles。key 為已核實持有人的 ssh-ed25519 公鑰，只有演算法與 Base64 兩欄。roles 是 distribution、acceptance、baseline 的授權子集。管理員須核實帳號、作者清單、金鑰及角色，撤權時移除金鑰。私鑰留在覆核者手中。

每個角色使用同名的 ROLE.json 和 ROLE.json.sig。簽署前核對原始碼、掃描證據、發布範圍和對應摘要。覆核者使用 OpenSSH 的 `ssh-keygen -Y sign -f KEY -n MultiAgentZeta-ROLE ROLE.json` 簽署原始檔案，將 ROLE 換成實際角色。每份 JSON 含 role、subject、reviewer（平台數字 ID）、issued、expires（UTC 日期，開頭含、結尾不含）及 decisions。政策沿用安全例外最長 30 日。工具以 10 秒為本機驗簽與每次本機 Git 版本、工作樹查詢的逾時政策。禁止自審、重複金鑰、重複欄位與過期簽章。

distribution 使用 independent-review.json 的 distribution_subject，綁定編譯器、建置腳本、來源與公告鎖定資料。decisions 以三個套件名稱為鍵，每筆含 id（公告）、reason（核對理由）、limitations（證據限制）及 result（fixed 或 blocked）。任何套件缺件、來源版本不合、編譯證據不符或簽章錯誤都會阻擋。公開 PR 執行器不配置正式核准檔案。核准後在可信控制區重跑本頁的重建及雙重稽核。GitHub 必要檢查及程式碼審查仍需通過。

控制區檔案與各層目錄由 root 擁有，禁止符號連結及群組或其他人寫入。撤銷時將 independent_review.digest(原判定 JSON 物件) 的十六進位摘要加入 registry.json 的 revoked 清單。撤回角色或金鑰也會使重新驗證失敗。到期、撤銷、證據或主體更動後，重新核實作者與授權、產生空白草稿並重新覆核簽署。不得修改舊簽章內容。逐筆列出實際查核證據及限制，工具拒絕已知占位文字、重複理由與誤貼的推送指令，內容正確性仍需人工審查。

控制區分列直接公告與 SBOM，以免重複計數。編譯器核心標頭需另查主機核心，分類不解除阻擋。PostgREST 重建檢查預編譯封存的未解析引用、正向對照、libpq 驗證回呼與 UTF-8 行為。這些檢查無法排除先前內聯或涵蓋所有執行路徑，HSEC、glibc 與 OpenSSL 仍須追蹤適用公告及修補重建。
