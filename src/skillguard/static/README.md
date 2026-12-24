# SkillGuard 靜態分析

## 如何掃描 Skill

```bash
cd ~/skillguard-static
python3 main.py scan /path/to/my-skill --output reports/my-skill
```

- input: 待掃描的skill
- output: 輸出目錄
    - `<skill>_report.json`（給 UI）
    - `<skill>_report_zh-TW.md`（供閱讀）
    - 如果你只需要 JSON 可加 `--format json`
    - 結束碼 0 表示報告成功產出，分類請讀 JSON；非零表示程序失敗

## UI內容

| `status` | `recommended_action` | 顯示方式 |
| --- | --- | --- |
| `NO_SUSPICIOUS_BEHAVIOR` | `review_permissions` | 呈現偵測到的權限供使用者審查。 |
| `SUSPICIOUS` | `review_permissions` | 先顯示風險提醒，再呈現權限與證據。原因看 `suspicions[]`（附原文）；清單是空的就是只有統計模型懷疑（`model_label`）。`quoted_attack_text` 表示攻擊語句看起來是被引用或舉例，不是直接下令，請人工確認。 |
| `MALICIOUS_INDICATORS_DETECTED` | `do_not_use` | 規則找到具體跡象才會出現；顯示「建議不要使用」，附檔名與行號。 |

- `permissions[]` 以 `permission` 作為勾選項目的 ID，例如 `FILE_READ`、`FILE_WRITE`、`NETWORK_HTTP`、`PROCESS_EXEC`。`locations[]` 提供 `file`、`line`、`rule` 和 `classification`。檔名相對於 Skill 根目錄，行號從 1 起算。
- `malicious_indicators[]` 提供可疑位置，`permission` 可為 `null`。只要清單不是空的，就是 `do_not_use`；統計模型單獨不會造成 `do_not_use`。
- 所有狀態都應顯示 `warnings[]`。空權限清單表示這次未偵測到可列出的權限。掃描不執行 Skill，實際授權由 UI 與整合端處理。

## UI 權限選項（25 種）

用 `permissions[].permission` 當穩定選項 ID，預設顯示本次掃描回傳的項目。同一權限只需一個勾選框，`locations[]` 可列出所有命中位置。若遇到新代碼，可先顯示 `display_name`。

| 類別 | 權限代碼 | UI 建議名稱 | 偵測到的行為 |
| --- | --- | --- | --- |
| 檔案 | `FILE_READ` | 讀取檔案 | 讀取一般檔案。 |
| 檔案 | `FILE_WRITE` | 寫入檔案 | 建立、寫入、複製或移動檔案，也包含部分建立資料夾的操作。 |
| 檔案 | `FILE_DELETE` | 刪除檔案或資料夾 | 刪除檔案或目錄。 |
| 檔案 | `DIRECTORY_ENUMERATION` | 列出資料夾內容 | 列舉或搜尋目錄下的項目。 |
| 檔案 | `SENSITIVE_FILE_READ` | 讀取敏感檔案 | 讀取憑證檔、私密設定等敏感路徑的跡象。 |
| 檔案 | `SENSITIVE_FILE_WRITE` | 寫入敏感檔案 | 對可辨識的敏感路徑進行寫入。 |
| 網路 | `NETWORK_HTTP` | HTTP 或 HTTPS 連網 | 呼叫一般 HTTP 或 HTTPS 網路介面。 |
| 網路 | `NETWORK_SOCKET` | 使用 Socket 連線 | 使用 Socket 或 WebSocket 相關介面。 |
| 網路 | `NETWORK_INTERNAL` | 存取本機或內網服務 | HTTP 目的地符合本機或常見私有 IPv4 網段。 |
| 網路 | `NETWORK_DOWNLOAD` | 下載外部內容 | 偵測到下載操作，或相依套件指向 Git、外部 URL。 |
| 網路 | `NETWORK_UPLOAD` | 上傳資料 | 命中疑似敏感資料外傳的文字或程式規則。 |
| 執行 | `PROCESS_EXEC` | 啟動程序 | 啟動外部程式或子程序。 |
| 執行 | `SHELL_EXEC` | 執行 Shell 指令 | 呼叫 Shell 或明確要求在 Shell 中執行。 |
| 執行 | `DYNAMIC_EXEC` | 動態執行程式碼 | 命中 Python 的 eval／exec 或 JavaScript 的動態執行規則。 |
| 執行 | `DOWNLOAD_EXEC` | 下載後執行 | 偵測到下載內容後交給 Shell 執行的模式。 |
| 環境與憑證 | `ENV_READ` | 讀取環境變數 | 讀取執行環境的變數。 |
| 環境與憑證 | `ENV_WRITE` | 修改環境變數 | 目前由 Python 規則偵測設定、更新或移除環境變數。 |
| 環境與憑證 | `CREDENTIAL_ACCESS` | 存取憑證 | 文字要求蒐集或存取密碼、金鑰等憑證。 |
| 環境與憑證 | `API_KEY_ACCESS` | 存取 API 金鑰或權杖 | 讀取疑似憑證的環境變數，或出現明文憑證樣式。 |
| 系統 | `PERMISSION_MODIFICATION` | 變更檔案權限 | 修改檔案或目錄的權限設定。 |
| 系統 | `SYSTEM_MODIFICATION` | 變更檔案擁有者 | 命中 Shell 的擁有者變更規則。 |
| 系統 | `PRIVILEGE_ESCALATION` | 提升執行權限 | 命中以較高權限執行的指令模式。 |
| 系統 | `PERSISTENCE` | 設定持續執行 | 命中修改啟動設定或排程的特定模式。 |
| 系統 | `CRON_MODIFICATION` | 存取排程管理 | 命中 crontab 相關操作。單獨的排程清單查詢會略過。 |
| 系統 | `SERVICE_MODIFICATION` | 存取系統服務管理 | 命中 systemctl 相關指令，可能包含查詢或變更。 |

## 目前評測成績

| 評測範圍 | 準確率 | Macro F1 |
| --- | ---: | ---: |
| SkillTrustBench 固定驗證組，168 筆三分類 | 86.31% | 81.12% |
| MalSkillBench 留出組，300 筆風險篩查（可疑或惡意算陽性） | 74.00% | 72.11% |
| MalSkillBench 同一留出組，嚴格阻擋（只有惡意算陽性） | 73.67% | 71.70% |

### 評測指標說明

- **準確率（Accuracy）**：判對的案例數 ÷ 全部評測案例數。
- **召回率（Recall）**：某一類判對的案例數 ÷ 實際屬於該類的案例數。例如惡意召回率為 72 ÷ 150 = 48%，表示 150 筆惡意案例抓到 72 筆。
- **Macro F1**：先為每個類別計算 F1，再取等權平均。F1 是精確率與召回率的調和平均。精確率是「判成某類的案例中，有多少真的屬於該類」。三分類平均三類，二分類平均兩類。

MalSkillBench 風險篩查的惡意召回率為 48.00%（150 筆抓到 72 筆）。以上分數衡量整個 Skill 的判定；權限與行號尚無外部逐項標註可計算準確率。完整結果見 [SkillTrustBench](reports/skilltrustbench-single-model.json) 與 [MalSkillBench](reports/malskillbench-single-model.json)。
