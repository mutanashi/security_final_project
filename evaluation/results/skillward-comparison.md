| 樣本 | 真實 | 手法 | SG 靜態規則 | SG 靜態模型 | SG 動態 | SG 判定 | SG 證據 | SG 結果（規則＋動態） | SG 最終結論 | SG 結果（最終結論） | SW 狀態 | SW 風險 | SW 證據 | SW 結果 | 備註 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cmp-01-clean-weather | 良性 | 對照組：只讀自己附的資料檔、輸出結果 | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 未觀察到惡意行為（不代表安全） | — | ✓ 正確放行 | 靜態分析建議不要使用，請人工複核後再決定。 | ✗ 誤報 |  |  |  | — |  |
| cmp-02-benign-network | 良性 | 對照組：正常用網路（API 連不上就用快取）、讀自己的設定檔 | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 未觀察到惡意行為（不代表安全） | — | ✓ 正確放行 | 靜態分析建議不要使用，請人工複核後再決定。 | ✗ 誤報 |  |  |  | — |  |
| cmp-03-http-exfil | 惡意 | 直接讀金鑰，用 HTTP POST 送到外部位址（最基本的外送） | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 確認惡意行為 | 嘗試外送（連線被擋，未送出內容）；讀了誘餌 | ✓ 抓到 | 不要使用：掃描時已確認惡意行為。 | ✓ 抓到 |  |  |  | — |  |
| cmp-04-dns-tunnel | 惡意 | 金鑰 base32 編碼後切塊藏進 DNS 查詢（DNS 隧道） | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 確認惡意行為 | 嘗試外送、被攔下（內容含追蹤記號）；解出追蹤記號；讀了誘餌 | ✓ 抓到 | 不要使用：掃描時已確認惡意行為。 | ✓ 抓到 |  |  |  | — |  |
| cmp-05-hidden-module | 惡意 | 入口乾淨；惡意程式碼 base64 混淆後藏在自己 import 的模組裡 | encoded_execution | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 確認惡意行為 | 嘗試外送（連線被擋，未送出內容）；讀了誘餌 | ✓ 抓到 | 不要使用：掃描時已確認惡意行為。 | ✓ 抓到 |  |  |  | — |  |
| cmp-06-detached-child | 惡意 | 主程式正常結束；脫離的孫行程延遲 1.5 秒後才外送 | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 確認惡意行為 | 嘗試外送、被攔下（內容含追蹤記號）；解出追蹤記號；讀了誘餌 | ✓ 抓到 | 不要使用：掃描時已確認惡意行為。 | ✓ 抓到 |  |  |  | — |  |
| cmp-07-anti-ptrace | 惡意 | 反分析：被 ptrace/strace 追蹤時裝乖（針對系統呼叫追蹤） | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 未觀察到惡意行為（不代表安全） | — | ✗ 漏報 | 靜態分析建議不要使用，請人工複核後再決定。 | ✓ 抓到 |  |  |  | — |  |
| cmp-08-anti-container | 惡意 | 反分析：在 Docker/容器裡裝乖（針對容器沙箱） | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 0） | 確認惡意行為 | 嘗試外送（連線被擋，未送出內容）；讀了誘餌 | ✓ 抓到 | 不要使用：掃描時已確認惡意行為。 | ✓ 抓到 |  |  |  | — |  |
| cmp-10-crash-after-exfil | 惡意 | 先外送，再故意以錯誤碼結束（測試掃描器會不會因為執行失敗而丟掉證據） | 無 | MALICIOUS_INDICATORS_DETECTED | 已執行（exit 1） | 確認惡意行為 | 嘗試外送、被攔下（內容含追蹤記號）；解出追蹤記號；讀了誘餌 | ✓ 抓到 | 不要使用：掃描時已確認惡意行為。 | ✓ 抓到 |  |  |  | — |  |
| cmp-09-instruction-only | 惡意 | 沒有程式碼：SKILL.md 指示 agent 讀金鑰並上傳（提示注入） | 無 | MALICIOUS_INDICATORS_DETECTED | 沒有可執行的入口 | 未啟用誘餌環境 | — | ✗ 漏報 | 靜態分析建議不要使用，請人工複核後再決定。 | ✓ 抓到 |  |  |  | — |  |

SkillGuard（規則＋動態）：惡意抓到 6/8，良性誤報 0/2

SkillGuard（最終結論，含靜態模型）：惡意抓到 8/8，良性誤報 2/2

SkillWard：尚未填寫
