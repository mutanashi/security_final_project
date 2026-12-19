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

## 綜合判定規則 2.4

分數低於 30 為低風險，70 起為高危險。依操作類型、實測證據與操作目標加權，另保留重大風險最低分。分數不是惡意機率。完整分解見 assessment.breakdown。

若靜態程序警示均為 JavaScript 正規表示式的 exec 呼叫，檔案與快照雜湊相符且沒有對應的動態程序事件，可排除這類誤報。原始檢測紀錄保留，複核依據見 process_review。
