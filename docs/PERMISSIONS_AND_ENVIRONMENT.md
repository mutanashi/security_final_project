# SkillGuard 使用的權限與執行環境

本文件說明 SkillGuard 本身在主機上需要哪些權限、受測 skill 放在哪裡，以及目前驗證過的版本。

## 1. 受測 skill 與報告存放位置

| 位置 | 用途 | 權限 |
| --- | --- | --- |
| `input/` | 放要檢查的 skill，一個 skill 一個資料夾；可複製進來或用 `skillguard fetch <git 網址>` 下載（TUI 也可選其他資料夾） | bootstrap 建立為 `0700`，只有擁有者可讀寫；內容不進 git |
| `output/` | 報告預設位置：`output/<skill 名稱>/`（TUI 與 `--output` 可另選） | `0700`；輸出資料夾不可放在 skill 資料夾內；內容不進 git |
| `<輸出>/<slug>-artifacts/` | 動態分析證據：唯讀 snapshot、strace、profile | snapshot 設為唯讀；刪除前要先恢復擁有者寫入權限 |
| `<輸出>/<slug>_permission_decisions.json` | TUI 權限審查的勾選結果 | 只是紀錄，本身不授予任何權限 |
| `deps/` | 隔離套件庫（pip wheel、npm 快取） | `0700`，會檢查擁有者；不使用主機的 Python／npm 套件 |
| `settings.json`、`settings.history.json` | 已儲存設定與復原紀錄 | 與 checkout 同權限；已列入 `.gitignore` |

掃描時 skill 本身不會被修改：動態分析先把 skill 複製成唯讀 snapshot，沙箱內只看得到該副本（`/skill`）。

## 2. SkillGuard 需要的主機權限

不需要 root 或 sudo。需要以下核心功能（`./bootstrap.sh` 會逐項檢查，缺少時列出安裝指令，不會自行安裝系統套件）：

| 需要 | 原因 | 檢查方式 |
| --- | --- | --- |
| 非特權 user namespace | bubblewrap 用它建立隔離的檔案系統、PID、網路命名空間 | bootstrap 執行 bwrap 測試 |
| ptrace 追蹤子程序（Yama `ptrace_scope` 0 或 1） | strace 記錄 skill 的系統呼叫 | `/proc/sys/kernel/yama/ptrace_scope` |
| Landlock ABI ≥ 4 | 在沙箱內再限制檔案存取與 TCP 連線 | 自我測試 |
| 讀取受測 skill 資料夾 | 靜態分析與建立 snapshot | — |
| 寫入輸出資料夾與 `deps/` | 報告、證據、套件庫 | — |
| 網路（只有 `--deps download` 或 `skillguard fetch` 時） | pip／npm 在獨立沙箱下載套件；`fetch` 以 git 淺層 clone（不跑 hook、submodule、LFS）；skill 本身仍無網路 | — |

## 3. 受測 skill 在沙箱內的權限

預設全部拒絕：無網路、`/skill` 唯讀、`/workspace` 不可執行、清空環境變數，並限制 CPU 時間（5 秒）、記憶體、同時開啟檔案數（32）與每個進入點的執行時間（記憶體與逾時可在 `skillguard config` 調整）。可個別開放：

| `--allow` | TUI 勾選項 | 效果 |
| --- | --- | --- |
| `network` | 允許網路連線 | 共享主機網路，Landlock 不再限制 TCP connect |
| `skill_write` | 允許寫入 skill 目錄（隔離副本） | `/skill` 改為可寫的暫存副本，原始資料夾不變 |
| `workspace_exec` | 允許執行 workspace 中產生的檔案 | `/workspace` 加上執行權限 |
| `host_env` | 保留主機環境變數 | 不清空環境變數（可能洩漏 token） |

## 4. 權限分級（普通使用者／進階使用者）

TUI 的「權限統計與分級」與「權限審查」使用靜態分析組以大量 skill 統計的結果
（`static_analysis/權限比例與UI分級.md`：SkillTrustBench 556 筆＋MalSkillBench 留出 300 筆，
良性合計 316 筆）。良性命中率至少 5% 且可限定範圍的權限列為**普通**
（讀取檔案、寫入檔案、HTTP 連網），其餘 22 種列為**進階**。

- 普通使用者模式：只列普通權限和建議範圍，並提示還有幾項進階權限待審查，可展開。
- 進階使用者模式：兩級全部展開，並顯示權限 ID 與基準資料命中率。
- 所有權限預設未授權；勾選進階權限或在「建議不要使用」的 skill 上勾選，都要逐項確認。

## 5. 目前驗證過的環境（2026-12-13）

| 項目 | 版本 |
| --- | --- |
| 作業系統 | Ubuntu 26.04 LTS，kernel 7.0.0-14-generic，Landlock ABI 8 |
| Python | 3.14.4（套件要求 ≥ 3.11，無執行期相依套件） |
| bubblewrap | 0.11.1（Ubuntu 套件 0.11.1-1ubuntu0.3） |
| strace | 6.19 |
| Node.js／npm | 22.22.1／9.2.0（只有 Node skill 與 npm 相依套件需要） |
| pip（隔離套件庫使用） | 25.1.1 wheel，複製到 `deps/tools/` |
| 靜態分析模型 | `skillguard-static`，`skillguard-static.bin.gz` SHA-256 `c63cd334dc51f2eb8b45b9ec7041017159fe19fd2aafe486cfb9dd82bbff3c28` |

動態分析不使用 AI 模型：判斷來自系統呼叫紀錄與規則，執行範圍由 bubblewrap、Landlock 與資源上限限制。

## 6. 待定事項

- **AI 模型**：靜態模型的 `model_version` 目前只有名稱 `skillguard-static`，沒有版本號；建議以上表 SHA-256 作為固定版本，更新模型時一併更新。
- **函式庫版本**：SkillGuard 本身沒有第三方相依套件。受測 skill 的相依套件依其 `requirements.txt`／`package.json` 安裝，目前不使用 lock 檔，版本可能隨下載時間不同。
- **Ubuntu 版本**：目前只在上表環境驗證；要支援的最低版本需另外決定並測試（主要取決於 bubblewrap、Landlock ABI ≥ 4 與 user namespace 設定）。
