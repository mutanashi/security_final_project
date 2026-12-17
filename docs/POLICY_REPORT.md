# SkillGuard 使用者審查報表

先看 [未審查](examples/policy/unreviewed/synthetic-demo_user_report.md) 和 [部分同意](examples/policy/partial/synthetic-demo_user_report.md)。兩份使用合成掃描資料，部分同意包含普通讀取、HTTP 及進階 ENV_WRITE。未勾選 Shell 仍會顯示高風險提示。

## 操作

在專案根目錄，用 WSL 或 Linux 執行以下命令。請使用獨立的測試輸出目錄。

```bash
export PYTHONPATH=src
python3 -B -m skillguard scan tests/fixtures/skills/benign --output output/benign
python3 -B -m skillguard menu
python3 -B -m skillguard report output/benign --skill benign
```

掃描完成便寫出繁中 Markdown 與 JSON。僅做靜態掃描時加上 `--static-only`。原有格式和語言參數繼續控制掃描器報告。報表命令可省略 --skill 處理該目錄內所有靜態報告，離線重建不執行 Skill。batch 保留原行為。

TUI 選擇報告資料夾後按 p。空白勾選或取消，m 切換檢視，進階項目沿用逐項確認。按 w 儲存並預覽，按 v 查看已儲存摘要。未儲存變更不計入。離開時選擇儲存也會更新報表。

## 資料契約

原始 static 2.0、dynamic 1.2、combined 1.0、permission_decisions 1.0 保留各自格式。Adapter 重新計算 combined 並核對來源。只有靜態檔也能產生報表。若 combined 指明沒有動態報告，同名的殘留動態檔不參與審查。動態資料存在卻缺少 combined 時拒絕合併。

| 每個 Skill 的輸出後綴 | 用途 |
|---|---|
| _scan_binding.json | 每次掃描的 UUID 及來源 JSON 正規化 SHA-256。未完成的掃描不可重建 |
| _review_binding.json | 使用者儲存時的來源與決策摘要。保留在本機 |
| _policy_review.json | 唯讀 Schema 1.0。executable 永遠為 false |
| _user_report.md | 可閱讀的繁體中文摘要、權限表及證據索引 |

source 記錄各來源摘要，snapshot_hash 是動態快照檔案清單的摘要。decisions_hash 用於核對決策。這些摘要只檢查一致性，無法驗證來源簽章或目前磁碟上的 Skill。舊資料若缺少掃描識別，只能對照報告內容。無法分辨外部工具以完全相同資料重建的掃描。缺少審查綁定的舊決策不得自動勾選。

permissions 包含 CATALOG 全部 25 類。tier 控制顯示，risk 取自既有靜態掃描器。static、locations、dynamic、observations 分開保存。索引從 0 起算，對應原始動態報告相同 permission 的 observations。coverage 與 post 記錄檢查範圍和退出後的紀錄。目標、命令、環境、原始警告、stderr 與 trace 不列入分享報表。分享前仍請核對 Skill 名稱和相對檔名是否含有內部識別資訊。

original 保留 granted、not_granted 或 null。applicable 表示選擇符合報告綁定。decision 區分未審查 unreviewed、未勾選 not_granted、來源不符 unverified、同意類別但缺少範圍 needs_scope。scope 固定為 null，overwrite 和 authorized 固定為 false。四個沙箱開關只影響檢測。未觀察到的行為仍屬未知。

重建前移除前次衍生摘要，驗證失敗時保留原始證據。可依錯誤檢查 JSON 版本、Skill、重複鍵、ID 和來源。請勿手動調整摘要來對齊不同次掃描。相同輸出目錄應由單一寫入者使用。

## 待組員確認

建議日後新增可選的 scan_id、Skill 內容摘要及每個權限的 scope。需指定由哪個流程收集選取的檔案、目錄、必要外部網域，以及獨立的覆寫同意。這一版不推導任何範圍。

## 驗收

```bash
PYTHONPATH=src python3 -B -m unittest discover -s tests -p 'test_p*.py'
PYTHONPATH=src python3 -B -m unittest discover -s tests -p test_workspace.py
PYTHONPATH=src python3 -B -m unittest discover -s tests -p test_dynamic_normalize.py
```

2026-12-17 在 WSL 以 benign 實跑 scan。靜態模型回報 MALICIOUS_INDICATORS_DETECTED、do_not_use，規則沒有定位到惡意跡象。動態掃描器回報 unavailable、sandbox_marker_missing，診斷顯示 Landlock ABI 3 低於所需的 4。動態實際執行 0/1，降級報表可讀。成功、受阻與退出後事件以合成資料驗證。TUI 使用模擬按鍵測試。

## 風險排序與離線 HTML

掃描、儲存與 report 重建會一併輸出 *_user_report.html。用瀏覽器開啟，點選 R01 等編號定位程式碼，按 Ctrl+P 列印。編號只在同一份報告中有效。風險採用既有 RISK，各操作只計一次。相同風險優先列出已勾選的項目，事件表優先列出主程序退出後的活動。

## PhotoSort 相片整理工具（合成案例）

[開啟 HTML](examples/policy/photo-sort/PhotoSort_user_report.html) · [檢視 JSON](examples/policy/photo-sort/PhotoSort_policy_review.json)。此案例以進階檢視可選的權限模擬儲存，勾選列舉目錄、讀取及寫入，未勾選刪除與 HTTP。模擬背景連線遭阻擋。報表以本機規則和繁中範本產生，無須模型或 API。決策檔不保存操作者的檢視模式。
