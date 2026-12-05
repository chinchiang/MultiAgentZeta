# ADR-0003：Python 與 Rust 以獨立執行檔加結構化 JSON stdio 銜接

- **狀態**：已採納（v1.4.83）
- **日期**：2026-11-30
- **關聯**：ADR-0002（實作語言 Python 與 Rust）
- **修訂**：
  - v1.4.88 `maz-secrets` 退出執行期路徑：它的規則與 `toolkit/secrets_scan.py` 不一致，各自會漏掉對方遮罩得到的機密，而執行時又依機器上有沒有執行檔自動擇一（#109）。一次執行改為一律使用 Python 掃描器；`maz-secrets` 回報自己的規則版本 `maz-secrets-rules-v1`，只在明確傳入時使用。重新使用的條件見規格〈定義：機密掃描與遮罩〉未涵蓋。

  - v1.4.96 更正 `maz-secrets` 的「線性時間」說法：量測不成立。對只有 `-----BEGIN … PRIVATE KEY-----` 開頭而沒有結尾的輸入，125、250、500、1000 KB 各花 0.16、0.60、2.51、10.01 秒，輸入加倍時間約為四倍；同樣大小的一般文字都在 0.1 秒內（2026-12-05，除錯建置，單次量測）。原因是每遇到一個開頭就往後搜尋結尾直到輸入結束。這是已知限制：`maz-secrets` 不在執行期路徑上，重新使用前連同規則一致性一併處理；呼叫端的逾時仍會把過久的掃描記為受阻。

## 背景

ADR-0002 決定工具包以 Python 為預設語言，信任邊界與解析不可信輸入的元件採用 Rust，並將「Python 與 Rust 的銜接方式（獨立執行檔加結構化輸入輸出，或 PyO3 擴充模組）」留待第一個 Rust 元件時決定。

## 決定

- **銜接方式**：採用**獨立執行檔加上結構化 JSON 標準輸入輸出（stdio）**，不採用 PyO3 行程內擴充模組。
- **記憶體安全**：所有 Rust crate 頂端一律宣告 `#![forbid(unsafe_code)]`，由編譯器強制禁止 `unsafe`。
- **相依原則**：優先使用 Rust 標準函式庫（`std`），減少外部 crate 供應鏈暴露面（`TK-SUP-002`）。
- **硬逾時與故障隔離**：Python 主控制器透過 `subprocess.run(..., timeout=...)` 呼叫 Rust 執行檔；逾時或子行程異常時由作業系統強制終止子行程，控制器依 `TK-SEC-002`／`TK-RUN-001` 記為受阻，絕不拖垮主程序。
- **首批元件**：
  - `rust/maz-secrets`：送出前與專案檔案的機密掃描與遮罩，不使用會回溯的正規表示式（對應 `toolkit/secrets_scan.py`）。掃描時間不是線性，見修訂 v1.4.96。
  - `rust/maz-relay`：E1 內部網路回送 TCP 轉發器（對應 `toolkit/forward.py`）。
  - `rust/maz-extract`：SQL RLS 確定性事實擷取器（對應 `toolkit/extract.py`）。

## 考慮過的其他做法

- **PyO3 擴充模組**：雖可省去子行程序列化成本，但會讓 Rust panic／逾時與 Python 主程序共用行程空間，且需為 CPython 3.12 與 3.14 分別建置並雜湊鎖定多平台 wheel，大幅增加供應鏈與 CI 維護成本。

## 影響

- `rust/` 目錄建立 Cargo workspace，CI（`.github/workflows/docs-check.yml`）加入 `cargo test --manifest-path rust/Cargo.toml`。
- Python 端透過薄封裝呼叫編譯後的執行檔，並保留純 Python 實作作為無二進位檔時的接縫與比對基準。
- 自 v1.4.88 起，執行期的機密掃描一律使用純 Python 實作，不因有執行檔就改用 Rust：兩套實作只有在規則與結果經驗證一致後，才能互相取代（#109）。
