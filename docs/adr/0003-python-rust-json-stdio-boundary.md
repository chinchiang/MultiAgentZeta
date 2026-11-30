# ADR-0003：Python 與 Rust 以獨立執行檔加結構化 JSON stdio 銜接

- **狀態**：已採納（v1.4.83）
- **日期**：2026-11-30
- **關聯**：ADR-0002（實作語言 Python 與 Rust）

## 背景

ADR-0002 決定工具包以 Python 為預設語言，信任邊界與解析不可信輸入的元件採用 Rust，並將「Python 與 Rust 的銜接方式（獨立執行檔加結構化輸入輸出，或 PyO3 擴充模組）」留待第一個 Rust 元件時決定。

## 決定

- **銜接方式**：採用**獨立執行檔加上結構化 JSON 標準輸入輸出（stdio）**，不採用 PyO3 行程內擴充模組。
- **記憶體安全**：所有 Rust crate 頂端一律宣告 `#![forbid(unsafe_code)]`，由編譯器強制禁止 `unsafe`。
- **相依原則**：優先使用 Rust 標準函式庫（`std`），減少外部 crate 供應鏈暴露面（`TK-SUP-002`）。
- **硬逾時與故障隔離**：Python 主控制器透過 `subprocess.run(..., timeout=...)` 呼叫 Rust 執行檔；逾時或子行程異常時由作業系統強制終止子行程，控制器依 `TK-SEC-002`／`TK-RUN-001` 記為受阻，絕不拖垮主程序。
- **首批元件**：
  - `rust/maz-secrets`：送出前與專案檔案的線性時間機密掃描與遮罩（對應 `toolkit/secrets_scan.py`）。
  - `rust/maz-relay`：E1 內部網路回送 TCP 轉發器（對應 `toolkit/forward.py`）。
  - `rust/maz-extract`：SQL RLS 確定性事實擷取器（對應 `toolkit/extract.py`）。

## 考慮過的其他做法

- **PyO3 擴充模組**：雖可省去子行程序列化成本，但會讓 Rust panic／逾時與 Python 主程序共用行程空間，且需為 CPython 3.12 與 3.14 分別建置並雜湊鎖定多平台 wheel，大幅增加供應鏈與 CI 維護成本。

## 影響

- `rust/` 目錄建立 Cargo workspace，CI（`.github/workflows/docs-check.yml`）加入 `cargo test --manifest-path rust/Cargo.toml`。
- Python 端透過薄封裝呼叫編譯後的執行檔，並保留純 Python 實作作為無二進位檔時的接縫與比對基準。
