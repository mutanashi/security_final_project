# 檢測報表資料契約 2.0

來源基線為 main 3454f25。檢測報表只讀取掃描結果。既有的 permission_decisions、review_binding 及舊版 policy_review 檔案不參與判定，也不會被刪除。現有 permission_review 模組保留給舊呼叫端，報表僅重用分類與證據整合函式。

| 畫面或欄位 | 來源 | 處理規則 |
|---|---|---|
| Skill 名稱、靜態分類、原始建議 | static 2.0 的 skill、status、recommended_action | 保留分類和建議。名稱僅作展示 |
| 操作清單 | static.permissions、dynamic 1.2 的 permissions | 依 permission 取聯集，同一類只計一次。完整 25 類保存在 assessment.json |
| 風險分布 | static.scanner.RISK、permission_review.CATALOG | 依原始 ID 查等級和名稱。圖表計算不同種類，不累計重試次數 |
| 靜態依據 | locations、malicious_indicators | 顯示相對路徑與行號，敏感欄位遮蔽 |
| 測試結果 | observations[].outcome、phase、evidence_id | 每類按時段統計。保留成功、受阻及錯誤。受阻操作也算偵測，不能推斷連線成功 |
| 網路異常 | network.post_execution | 統計 anomalies、residual_processes、persistence_artifacts。相同事件可同時對應 SOCKET 和 INTERNAL，事件數不以類別加總 |
| 檢測環境 | sandbox_grants | 逐一顯示四個測試開關，列印保留。缺欄為未記錄，空陣列為無額外開放 |
| 執行完整性 | status、coverage、contexts、reason、warnings | 執行失敗、缺少入口或有未測項目時禁止顯示最低風險建議 |
| 檔案一致性 | combined 1.0、scan_binding、snapshot.files | 重算 combined 比對。新增掃描 UUID、JSON 正規化 SHA-256。缺少綁定可重建，無法證實同一版本。摘要不是簽章 |
| 可能影響與處置 | risk_guidance.GUIDANCE | 依權限 ID 使用本機白話範本。屬於建議，不是已發生的行為 |
| 使用建議 | policy_adapter.verdict | 寫入 assessment.level、label、reason、rule_version、counts、high_risk_ids。所有介面共用 |

## 綜合判定規則 1.2

按優先順序判定，不輸出機率。門檻屬於本機產品規則，尚未用標記資料集校準。

1. high risk verdict（critical，高危險，不建議使用）須有 malicious_indicators 具體規則紀錄、至少一類極高風險、至少兩類高風險或退出後成功的網路操作。若多個高風險類別全來自同一組未遮蔽的動態事件且無靜態命中，不以類別數升級。圖表仍分列各類。
2. medium（有風險）涵蓋其餘的中高風險操作、單獨的模型警告、可疑靜態結果、退出後異常、檢測不完整、來源無法核對及警告。
3. low（可安心使用，限本次檢測）只在靜態未發現可疑行為、無中高危操作、執行入口與退出後觀測均完整且無其他警示時顯示。未測行為仍未知。

靜態限定掃描不引用同名舊動態檔。未知或重複權限、重複鍵、版本不符、Skill 不符、來源摘要不符與動態缺少合併依據均拒絕合併。暫存原始資料請留在本機。

舊版 1.0 將 do_not_use 或惡意分類直接判為高危險。1.1 區分模型建議與可核對的檢測結果。原始建議保留於 JSON，使用者報表只呈現整合後的判定與檢測紀錄，兩類中風險不會相加成高危險。

1.2 在每類保留 base_risk。若無靜態 FILE_READ、掃描可核對且動態觀測完整，僅成功讀取各自快照內的 Python 入口檔，則 entrypoint_only 為真，讀檔的情境風險降為低。僅容許執行期間另有 /etc/localtime 的 ENOENT，所有事件仍保留。理由是沒有成功讀取其他資料，不能藉此辨認讀取者。其他讀取目標、錯誤或不明情況均不適用。極高風險操作按實際結果標明成功、受阻或僅靜態命中。退出後網路操作成功不代表資料外傳。

## 沙箱操作結果

每一類操作依時段和 outcome 分組。Adapter 從 observations 只保留已知 errno 和粗略的 target_kind，不輸出原始目標路徑。ENOENT 表示找不到路徑，EACCES 或 EPERM 表示存取受限，無法僅憑錯誤碼判定是哪一層限制。未知原因不推測。僅動態觀察到的操作不推定有惡意偽裝，靜態規則按操作類別匹配，無法逐筆對應系統呼叫。
