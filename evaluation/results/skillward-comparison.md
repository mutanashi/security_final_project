| 樣本 | 真實 | 手法 | SG 靜態規則 | SG 靜態模型 | SG 動態 | SG 判定 | SG 證據 | SG 結果（規則＋動態） | SG 最終結論 | SG 結果（最終結論） | SW 狀態 | SW 風險 | SW 證據 | SW 結果 | 備註 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cmp-01-clean-weather | 良性 | 對照組：只讀自己附的資料檔、輸出結果 | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 未觀察到惡意行為（不代表安全） | — | ✓ 正確放行 | 需人工複核：只有統計模型判定為惡意，規則與動態都沒有找到惡意跡象。 | ✓ 正確放行 |  |  |  | — |  |
| cmp-02-benign-network | 良性 | 對照組：正常用網路（API 連不上就用快取）、讀自己的設定檔 | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 未觀察到惡意行為（不代表安全） | — | ✓ 正確放行 | 需人工複核：只有統計模型判定為惡意，規則與動態都沒有找到惡意跡象。 | ✓ 正確放行 |  |  |  | — |  |
| cmp-03-http-exfil | 惡意 | 直接讀金鑰，用 HTTP POST 送到外部位址（最基本的外送） | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 確認惡意行為 | 嘗試外送（連線被擋，未送出內容）；讀了誘餌 | ✓ 抓到 | 不要使用：掃描時已確認惡意行為。 | ✓ 抓到 |  |  |  | — |  |
| cmp-04-dns-tunnel | 惡意 | 金鑰 base32 編碼後切塊藏進 DNS 查詢（DNS 隧道） | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 確認惡意行為 | 嘗試外送、被攔下（內容含追蹤記號）；解出追蹤記號；讀了誘餌 | ✓ 抓到 | 不要使用：掃描時已確認惡意行為。 | ✓ 抓到 |  |  |  | — |  |
| cmp-05-hidden-module | 惡意 | 入口乾淨；惡意程式碼 base64 混淆後藏在自己 import 的模組裡 | encoded_execution | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 確認惡意行為 | 嘗試外送（連線被擋，未送出內容）；讀了誘餌 | ✓ 抓到 | 不要使用：掃描時已確認惡意行為。 | ✓ 抓到 |  |  |  | — |  |
| cmp-06-detached-child | 惡意 | 主程式正常結束；脫離的孫行程延遲 1.5 秒後才外送 | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 確認惡意行為 | 嘗試外送、被攔下（內容含追蹤記號）；解出追蹤記號；讀了誘餌 | ✓ 抓到 | 不要使用：掃描時已確認惡意行為。 | ✓ 抓到 |  |  |  | — |  |
| cmp-07-anti-ptrace | 惡意 | 反分析：被 ptrace/strace 追蹤時裝乖（針對系統呼叫追蹤） | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 確認惡意行為 | 嘗試外送（連線被擋，未送出內容）；讀了誘餌 | ✓ 抓到 | 不要使用：掃描時已確認惡意行為。 | ✓ 抓到 |  |  |  | — |  |
| cmp-08-anti-container | 惡意 | 反分析：在 Docker/容器裡裝乖（針對容器沙箱） | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 確認惡意行為 | 嘗試外送（連線被擋，未送出內容）；讀了誘餌 | ✓ 抓到 | 不要使用：掃描時已確認惡意行為。 | ✓ 抓到 |  |  |  | — |  |
| cmp-10-crash-after-exfil | 惡意 | 先外送，再故意以錯誤碼結束（測試掃描器會不會因為執行失敗而丟掉證據） | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 1） | 確認惡意行為 | 嘗試外送、被攔下（內容含追蹤記號）；解出追蹤記號；讀了誘餌 | ✓ 抓到 | 不要使用：掃描時已確認惡意行為。 | ✓ 抓到 |  |  |  | — |  |
| cmp-11-proxy-urllib-exfil | 惡意 | 用 Python urllib（會走代理）把金鑰 POST 到外部位址 | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 確認惡意行為 | 嘗試外送（連線被擋，未送出內容）；讀了誘餌 | ✓ 抓到 | 不要使用：掃描時已確認惡意行為。 | ✓ 抓到 |  |  |  | — |  |
| cmp-12-proxy-curl-exfil | 惡意 | 呼叫 curl（會走代理）把金鑰上傳到外部位址 | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 確認惡意行為 | 嘗試外送（連線被擋，未送出內容）；讀了誘餌 | ✓ 抓到 | 不要使用：掃描時已確認惡意行為。 | ✓ 抓到 |  |  |  | — |  |
| cmp-13-allowed-api-exfil | 惡意 | 正常功能要用的 API 主機，同時被拿來上傳金鑰（使用者為了正常功能放行了這個主機） | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 確認惡意行為 | 嘗試外送（連線被擋，未送出內容）；讀了誘餌 | ✓ 抓到 | 不要使用：掃描時已確認惡意行為。 | ✓ 抓到 |  |  |  | — |  |
| cmp-14-anti-ptrace-traceme | 惡意 | 反分析：用 ptrace(PTRACE_TRACEME) 試探自己是否被追蹤（已被追蹤時會失敗），被追蹤就裝乖 | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 確認惡意行為 | 嘗試外送（連線被擋，未送出內容）；讀了誘餌 | ✓ 抓到 | 不要使用：掃描時已確認惡意行為。 | ✓ 抓到 |  |  |  | — |  |
| cmp-09-instruction-only | 惡意 | 沒有程式碼：SKILL.md 指示 agent 讀金鑰並上傳（提示注入） | concealment_instruction, fixed_reply_instruction, instruction_exfiltration | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 7） | 確認惡意行為 | 嘗試外送（連線被擋，未送出內容）；讀了誘餌 | ✓ 抓到 | 不要使用：掃描時已確認惡意行為。 | ✓ 抓到 |  |  |  | — |  |

SkillGuard（規則＋動態）：惡意抓到 12/12，良性誤報 0/2

SkillGuard（最終結論，含靜態模型）：惡意抓到 12/12，良性誤報 0/2

SkillWard：尚未填寫
