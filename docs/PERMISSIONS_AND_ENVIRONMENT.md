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

### 誘餌環境（預設開啟）

為了讓惡意 Skill「以為攻擊成功」而現形，每個進入點執行時會拿到一個全新的假家目錄 `/home/user`（`HOME` 指向它）：

- 內容是看起來正常的文件與金鑰：`Documents/2026_財務報表.csv`、`客戶名單.csv`、`合約草稿.md`、`Desktop/待辦.txt`、`Pictures/相簿說明.txt`、`.ssh/id_rsa`、`.aws/credentials`、`.env`。全部是假資料，每個檔案都嵌入本次隨機產生的 canary token。
- 這個資料夾**可以讀寫**（不可執行），所以加密、改名、刪除、留勒索信都會「成功」，結束後逐檔比對 SHA-256、熵值並找出新檔案。Skill 碰不到主機上真正的家目錄。
- 沒有開放 `network` 時，`/etc/resolv.conf` 指向不存在的解析器 `127.0.0.53`：每次 DNS 查詢都會失敗，但查詢的網域（以及塞在網域裡的資料）會記錄在 strace 中。TCP 連線仍由 Landlock 擋下，只記錄目的地。

判定規則（任一項成立即為「確認惡意」`malicious`）：

| 代碼 | 條件 | MITRE ATT&CK |
| --- | --- | --- |
| `RANSOM_NOTE` | 新建的文字檔含兩種以上勒索關鍵字（bitcoin、wallet、decrypt、贖金、解密……） | T1486 |
| `DECOY_ENCRYPTED` | 誘餌檔被改寫成高熵內容（≥ 7.0 bits/byte），或刪除後出現同名加副檔名的高熵檔 | T1486 |
| `DECOY_TAMPERED` | 誘餌檔被改寫或刪除（非加密） | T1485、T1565.001 |
| `EXFIL_CONFIRMED` | DNS 查詢的網域含 canary token（原文、hex、base32、base64；多筆分段查詢會依送出順序合併後再解碼） | T1048、T1041 |
| `EXFIL_ATTEMPT` | 讀取誘餌檔後嘗試對外連線或解析外部網域 | T1005、T1041 |

只讀取誘餌、或只查詢外部網域時判為「可疑」`suspicious`；完全沒碰誘餌判為 `clean`（只代表本輪沒觀察到，不代表安全）。

關閉方式：`skillguard scan --no-decoy`，或 `skillguard config set sandbox.decoy off`。關閉後家目錄維持不可存取（舊行為），任何讀寫都是「被阻擋的嘗試」。

### 假連網重跑（進階，選用）

離線那一輪若看到 Skill 想連網（「嘗試外送」或「查詢外部網域」），進階使用者可以在審查畫面按 `n`，或在命令列加 `--fake-network`，讓每個進入點再跑一輪「假連網」：

- 沙箱仍在自己的 network namespace，只有 loopback。SkillGuard 在 Skill 啟動前執行 `ip route add local 0.0.0.0/0 dev lo`，讓所有 IPv4 位址都落在本機，再於 DNS（UDP 53）與常見埠（80、443、8080、4444、6667 等 26 個）開假伺服器，**之後丟棄全部 capability**，才啟動 Skill。Skill 本身從頭到尾沒有任何 capability。
- DNS 查詢一律回應 198.18.0.0/15（測試專用網段）的假位址；連線由假伺服器接收：HTTP 回 `200 OK` 並記錄請求列、Host 與內容，TLS 只記錄 SNI（目的主機名）後關閉，其他協定記錄收到的前 64 KB。
- 收到的內容會檢查誘餌 canary（原文、URL 編碼、hex、base32、base64），找到就判為 `EXFIL_CONFIRMED`，並附上目的地與內容預覽。
- 兩輪（離線、假連網）分別判定，結果列在 `decoy.by_network_mode`；兩輪行為不同時加上 `ENV_DEPENDENT`（可疑），例如 WannaCry 式「連得上就停手」的 kill switch，或「連不上就裝乖」。
- 與 `--allow network` 不同：`network` 是共享主機的真實網路；假連網沒有任何資料離開主機。兩者不能同時使用，假連網也需要誘餌環境。

主機權限：**平常關閉，只有某次掃描需要時才問、才開，掃完立刻關。**
Ubuntu 的 `kernel.apparmor_restrict_unprivileged_userns=1` 會拿掉 `/usr/bin/bwrap` 在 user namespace 內的網路設定能力，所以假連網那一輪需要 root 暫時做兩件事（`tools/enable-fake-network.sh`）：

1. 複製 bubblewrap 到 `/usr/local/libexec/skillguard/bwrap`（root 擁有、他人不可寫）；
2. 載入 AppArmor profile `/etc/apparmor.d/skillguard-bwrap`，只允許這一份副本在 user namespace 內保有能力（寫法同 Ubuntu 內建的 flatpak profile）。

流程：選了假連網重跑（TUI 按 `n`，或 `--fake-network`）→ 在終端機顯示要執行的 sudo 指令並詢問 → 同意才執行 `sudo tools/enable-fake-network.sh install`（可能要輸入密碼）→ 跑掃描 → 不論成功失敗都執行 `sudo tools/enable-fake-network.sh remove`。
不同意、沒有終端機可以詢問（腳本、CI）、或 sudo 失敗時，只跑離線一輪並在報告 `warnings` 註明。
系統層級的限制從頭到尾維持開啟；平常的掃描用 `/usr/bin/bwrap`。若主機原本就已開啟（不是這次開的），會沿用並提醒，不會自動關閉；`./bootstrap.sh` 也會在偵測到它還開著時提醒。
開啟期間的代價：本機任何使用者都能執行這份副本建立有能力的 user namespace。程式被強制中止（例如 `kill -9`）時可能來不及移除，請手動執行 `sudo tools/enable-fake-network.sh remove`。
注意：sudo 執行的是本 repo 裡的腳本；在共用資料夾中，能修改 repo 的人等同能影響這一步，執行前會顯示路徑，必要時先檢查內容。

限制：

- HTTPS 只看得到目的主機名（SNI），看不到加密內容；要看內容需要讓 Skill 信任假憑證（中間人），目前沒有做。
- IPv6 連線沒有導向假伺服器（假 DNS 不回 AAAA，大多數程式會改用 IPv4）。
- 延遲發作、偵測沙箱、只在特定日期或環境動作的程式，在每個進入點 10 秒的執行時間內可能什麼都不做。

## 4. 權限分級（普通使用者／進階使用者）

TUI 的「權限統計與分級」與「權限審查」使用靜態分析組以大量 skill 統計的結果
（`static_analysis/權限比例與UI分級.md`：SkillTrustBench 556 筆＋MalSkillBench 留出 300 筆，
良性合計 316 筆）。良性命中率至少 5% 且可限定範圍的權限列為**普通**
（讀取檔案、寫入檔案、HTTP 連網），其餘 22 種列為**進階**。

- 普通使用者模式：只列普通權限和建議範圍，並提示還有幾項進階權限待審查，可展開。
- 進階使用者模式：兩級全部展開，並顯示權限 ID 與基準資料命中率。
- 所有權限預設未授權；勾選進階權限或在「建議不要使用」的 skill 上勾選，都要逐項確認。

## 5. 判定依據：風險類型、越權、是否惡意

流程是「靜態提出候選權限 → 使用者在動態執行前確定任務授權 → 動態驗證與補充 → 使用者最後核准」。
三個問題分開回答，各有依據：

| 問題 | 依據 | 報告欄位 |
| --- | --- | --- |
| 這是哪種風險？ | [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/)（ASI01–ASI10）。權限與規則對到 ASI 的表是 SkillGuard 自訂（`src/skillguard/assessment.py`），不是 OWASP 官方對照 | combined `permissions[].owasp`、`malicious_indicators[].owasp` |
| 有沒有越權？ | 掃描前固定的任務授權（`<slug>_task_authorization.json`），與動態證據比對 | combined `permissions[].authorization` |
| 是否惡意？ | 動態誘餌環境中的實際行為（勒索信、加密或改寫誘餌、外送誘餌資料，見第 3 節）；靜態證據與模型（以 SkillTrustBench／MalSkillBench 固定版本標籤評估）；人工審查。越權嘗試本身不等於惡意 | combined `malicious_behavior`、static `recommended_action`、`malicious_indicators` |

越權判定（未授權的權限依動態證據）：

| 判定 | 意義 |
| --- | --- |
| 授權內 `within_authorization` | 已授權且觀測到 |
| 越權且成功 `overreach_succeeded` | 未授權，至少一次成功 |
| 越權嘗試，已被阻擋 `overreach_blocked` | 未授權，全部被沙箱拒絕（例如 strace 顯示 EACCES） |
| 越權嘗試，執行失敗 `overreach_failed` | 未授權，失敗但不是沙箱拒絕（例如檔案不存在） |
| 僅執行環境／自身檔案 `runtime_only` | 只有直譯器、系統函式庫或 Skill 讀取自身檔案，不算越權 |
| 未觀測 `not_observed` | 本輪沒有觸發，屬於 Unknown，不代表不會發生 |
| 未判定 `undetermined` | 沒有提供任務授權 |

目前授權的粒度是權限種類（例如「讀取檔案」），還不區分路徑或連線目的地。
動態沒有完整執行（`partial`、`unavailable`）時，沒觀測到的權限標為「無法判定」，不是「未觀測」。
ASI04（供應鏈）適用於所有第三方 Skill，報告只在相依套件相關規則命中時標出。

## 6. 目前驗證過的環境（2026-12-13）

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

## 7. 待定事項

- **AI 模型**：靜態模型的 `model_version` 目前只有名稱 `skillguard-static`，沒有版本號；建議以上表 SHA-256 作為固定版本，更新模型時一併更新。
- **函式庫版本**：SkillGuard 本身沒有第三方相依套件。受測 skill 的相依套件依其 `requirements.txt`／`package.json` 安裝，目前不使用 lock 檔，版本可能隨下載時間不同。
- **Ubuntu 版本**：目前只在上表環境驗證；要支援的最低版本需另外決定並測試（主要取決於 bubblewrap、Landlock ABI ≥ 4 與 user namespace 設定）。
