# output/

報告的預設位置。`skillguard scan input/NAME`（或選單）會寫到 `output/NAME/`：

- `NAME_report.json`、`NAME_report_zh-TW.md`：靜態分析
- `NAME_dynamic_report.json`、`NAME-artifacts/`：動態分析與證據（snapshot 唯讀）
- `NAME_combined_report.json`：合併結果
- `NAME_permission_decisions.json`：選單權限審查的勾選紀錄

這個資料夾的內容不會進 git，權限為 0700。舊版放在 `reports/` 的結果保留不動。

Default report location; contents are ignored by git.
