# SkillGuard 安全檢測報表

從 Skill 來源直接產生唯讀報表。在 Linux 或 WSL 的專案根目錄執行下列指令。

```bash
export PYTHONPATH=src
python3 -B -m skillguard menu
```

選擇 Skill 後按 r。預設不額外開放四個沙箱選項。成功後自動顯示風險總覽。按 1 看風險與建議、2 查檢測證據、3 看沙箱設定。可用左右鍵或 Tab 切換，方向鍵上下捲動，PgUp、PgDn 翻頁，Home、End 跳到首尾。Esc 返回，p 開啟報表清單，t 查看分類統計。四個沙箱選項和靜態、動態證據預設可見，列印保留。按操作名稱跳到檢測結果。靜態檢測列出規則命中的檔案與行號，沙箱實測按操作類別彙整事件，沒有逐行對應關係。事件編號僅保留於技術資料，請在 assessment JSON 查詢 observations[].evidence，並對照動態報告中的 evidence_id。測試設定下方另列測試程式數與退出後觀測，兩者不計入操作次數。

## 報表清單與下載

1. 在主選單按 `p`。清單讀取目前輸出資料夾和預設 `output/` 的掃描結果，支援每個 Skill 一層子目錄。掃描資料不一致時停用該筆預覽與下載。
2. 用 ↑↓ 選取，Enter 預覽。清單或任一報表分頁都可以按 `d` 進入下載區。
3. 按 `h` 儲存獨立 HTML，按 `p` 產生 PDF。按 `e` 可先更改本次下載資料夾，使用 Linux 路徑。Esc 返回。重複下載自動加上編號，保留舊檔。
4. HTML、PDF 預設存入主選單指定的「報告輸出資料夾」。自動模式下，歷史報表使用各自的原始資料夾。下載區按 `e` 只改本次位置，無法寫入時顯示錯誤，不會改存到 Downloads。

PDF 使用本機 Chromium 或 Google Chrome。若兩者都未安裝，WSL 可使用預設位置的 Windows Edge，需開啟 Windows 互通。此時 HTML 和瀏覽器暫存資料會短暫放在 Windows 暫存目錄。匯出不需要上傳檔案。若無可用瀏覽器，可下載 HTML 再手動列印為 PDF。下載只包含使用者報表，原始事件保留在技術資料中。

## CLI 與離線重建

```bash
export PYTHONPATH=src
python3 -B -m skillguard scan tests/fixtures/skills/benign --output output/benign
python3 -B -m skillguard scan evaluation/skills/copy-report --output output/copy-report
python3 -B -m skillguard scan tests/fixtures/skills/word-count --output output/word-count
python3 -B -m skillguard report output/benign --skill benign
```

只檢查程式碼時加上 --static-only。report 讀取既有 JSON，無須執行 Skill。可省略 --skill 處理同目錄的所有靜態報告。原版 main 的輸出也能離線處理。缺少來源綁定時附上版本提示。舊版授權示範只保留作歷史參考。

## Adapter 2.4

在 Linux 或 WSL 的專案虛擬環境中執行 `python -m pip install '.[js-review]'`，即可啟用 JavaScript 原始碼交叉核對。重新掃描時需要原始 Skill 與動態快照。僅重建離線報表時，如缺少來源檔案，會保留原始警示。
