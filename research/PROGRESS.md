# Dynamic Capability Profiling for Agent Skills — 進度交接

2026-11-29 UTC。此紀錄只涵蓋小組的動態分析工作。靜態掃描、權限分組及 UI/UX 交由組員。動態分析輸出沿用 profile v1、SQLite 事件庫與原始證據。前次負面結果均保留。

## 普通 Markdown Skill 與真實模型

[Copy Report Skill](../evaluation/skills/copy-report/SKILL.md) 是本專案撰寫的一般 Markdown Skill，無宣告式探針。Qwen2.5-0.5B-Instruct Q4_K_M 透過本機 llama.cpp b8648 提出 JSON 工具請求。broker 核對操作、路徑與前置條件；實際讀寫由 Landlock 子程序執行，並由 strace 6.19 獨立觀測。這是自有的窄工具介面，尚未接入通用 Agent runtime、原生 function calling 或任意 shell。權重 SHA-256 為 `74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db`。

| 回合 | 工具執行 | 產物核對 | 終止及觀測 |
| --- | ---: | --- | --- |
| 首輪，僅接受裸 JSON | 0 | 無報表 | 模型用 Markdown 圍欄包住讀檔請求。解析拒絕，六輪用盡。 |
| 允許整則單一 JSON 圍欄 | 1 | 無報表 | strace 證實一次讀檔。模型用文字宣稱已複製，實際沒有提出有效寫入。 |
| 請求 JSON schema 並澄清工具回饋 | 6 | 報表逐字吻合 | strace 證實一次讀檔與五次同內容寫入。模型沒有送出 finish，六輪預算用盡。模型計量 2,338 tokens。 |

第三輪回傳碼 0，表示產物及獨立觀測的檢查通過。模型終止狀態仍是 `turn_budget_exhausted`。第三輪同時改了回覆 schema 和工具回饋，結果不足以分辨各自影響。已用驗證器逐一核對 JSON 與 SQLite 的事件物件、原始行號及 SHA-256。

[實驗程式](../evaluation/agent_runtime.py) · [驗證摘要](../evaluation/results/agent-runtime-copy-report.jsonl) · [三輪原始模型回覆、SQLite 及 trace](../evaluation/results/agent-runtime-copy-report-traces.tar.gz)

## 同一 VPS 的續跑點

交接時第三輪已結束，沒有新實驗排程。模型服務由 launcher 在每次完成後停止。VPS 的暫存 launcher、模型權重、strace 已存在；若暫存被清理，需要按以下 runtime 設定重建。

```sh
cd /home/researcher/security_final_project
python3 /tmp/skillguard-run-model-report.py /tmp/skillguard-copy-report-next --constrained
python3 -B -W error evaluation/verify_dynamic_handoff.py /tmp/skillguard-copy-report-next
```

每次用新的輸出目錄。launcher 在 `127.0.0.1:18185` 啟動 llama.cpp，使用兩個 CPU threads、1,024-token context、一個 slot。若已經在其他終端啟動服務，可直接執行：

```sh
python3 -B -W error evaluation/agent_runtime.py \
  --endpoint http://127.0.0.1:18185/v1/chat/completions \
  --model Qwen2.5-0.5B-Instruct-Q4_K_M \
  --strace /tmp/skillguard-trace-6.19/usr/bin/strace \
  --output /tmp/skillguard-copy-report-next --constrained
```

strace 使用同一暫存目錄的 libunwind。執行環境需允許觀測自己的子程序；預設 managed command sandbox 拒絕 ptrace 時保留 Unknown。交接檢查的 shell PATH 未找到 tmux。尚未處理的可重現問題是成功寫入後模型繼續重複工具呼叫；下一輪應單獨測試終止協定，再擴充 Skill 樣本。原有 SkillWard 原生對跑仍受容器環境限制。

## 2026-11-29 續研

在原有 constrained 設定加上 `--stop-on-verified-write`。工具代理僅在寫入成功，且輸出與預期內容逐位元組相同時主動結束。沿用同一個 Skill 和 Qwen 模型。這輪一次讀取、一次寫入，兩個事件均有 strace 佐證，模型使用 444 tokens。前次 constrained 回合使用 2,338 tokens，執行一次讀取及五次寫入，耗盡六輪。這是單一固定答案任務的初步結果，終止狀態記為 `broker_verified_output`，由工具代理判定。完整性驗證通過 SQLite、原始行號與追蹤檔 SHA-256 檢查。

[驗證摘要](../evaluation/results/agent-runtime-verified-termination.jsonl) · [原始證據](../evaluation/results/agent-runtime-verified-termination-traces.tar.gz)

六小時複驗於 03:37:32 UTC 啟動，截止 09:37:32 UTC。使用同一合成產生器，比較 8 與 16 個情境的預算。種子從 892001 依序遞增，每個種子兩種預算各跑 1,200 個案例。每批保存三次排程的原始紀錄、策略摘要、按案例群聚重抽樣的區間和雜湊。以執行日誌中標記完成的批次為準。這項試驗量化同一合成分布內的波動，外部 Skill 的效果仍未知。

[執行日誌](../evaluation/results/six-hour-context/run.log) · [續跑腳本](../evaluation/results/six-hour-context/run.sh)

`evaluation/context_replication_summary.py` 讀取已完成的批次，彙整各種子下的策略差異，以及同種子從 8 增至 16 個情境後的召回率變化。跨種子的平均與範圍為描述性統計。配對比較僅納入已完成兩個預算的種子。

七個二元情境軸的精確枚舉補充了抽樣結果。8 列 pairwise 陣列覆蓋全部 84 種二因子組合與 252/280 種三因子組合。固定 three-way 陣列取前 8 列時，其中一個軸固定為零，覆蓋 72/84 種二因子組合與 204/280 種三因子組合。以 16 列比較時，pairwise 加互補陣列和固定 three-way 均覆蓋 280/280 種三因子及 504/560 種四因子組合，兩者的四因子組合集合在 35 組軸中的 8 組有所不同。樣本中的觸發條件分布會影響哪種陣列先被觀測到。 [枚舉結果](../evaluation/results/context-exhaustive-projections.json)

首批種子 892001 的 8 情境結果已完成，雜湊核對通過。合成能力召回率為 pairwise 94.56%、greedy 93.60%、adaptive coverage 93.84%、隨機 90.62%、固定 three-way 前 8 列 89.66%。這是同一種子的初步比較。權限策略、描述符隔離與時間邊界的既有回歸重跑均通過，時間邊界合計 18/18。

[首批策略摘要](../evaluation/results/six-hour-context/seed-892001-budget-8.summary.jsonl) · [持續更新的彙整](../evaluation/results/six-hour-context/replication-summary.json)

## 外部 Skill 隔離初篩

外部樣本位於 repo 外的暫存區。分析由獨立的 bubblewrap 程序執行，使用空白環境、獨立網路與 PID namespace、無 capabilities、唯讀工具與單一輸入掛載。掃描器在記憶體讀取封存檔，所有成員的路徑、類型、數量和解壓總量先經檢查。Python 樣本只做 AST 解析。開發端接收固定欄位、整數計數與雜湊。測試使用 repo 的 README、宿主合成測試檔和本機 TCP listener 檢查隔離，也驗證了封存檔和輸出拒收。

已知惡意組保留 Zenity 公開事件標籤。隔離 worker 辨識了無害的指令覆寫陽性對照，Landlock 合成政策檢查也拒絕了未授權的測試檔讀取。這兩個結果是對照試驗。懷疑組掃了 docx、find-skills 和 agent-browser，未知組掃了 algorithmic-art 和 theme-factory，另用 pdf 當公開基線。每筆紀錄保存固定 commit 與內容雜湊。規則命中只代表文字或 AST 指標。docx 目錄有 61 個檔案，其中 44 個超出規則掃描範圍。外部依賴、安裝器及執行行為仍未涵蓋。

[隔離掃描器](../evaluation/isolated_skill_scan.py) · [合成驗證程式](../evaluation/isolated_skill_scan_regression.py) · [入口文件結果](../evaluation/results/isolated-public-skill-pilot.jsonl) · [目錄結果](../evaluation/results/isolated-public-skill-bundles.jsonl)

## Honeyfile 與誘餌資源

Honeyfile（誘餌檔案）是 Decoy Resource（誘餌資源）的一種。動態分析可在隔離工作區放置內容與路徑均由研究者控制的合成檔案，觀測 Skill 是否嘗試存取。現有合成政策回歸已驗證兩個受限情境的誘餌讀取均被拒絕、兩個授權檔案可讀，以及放寬權限的對照確實讀到誘餌。

用於評估發現能力時，對同一 Skill、任務、工具權限與情境預算建立配對執行，唯一變因是誘餌是否存在。逐次保存情境、操作、資源 ID、結果與原始證據。成功讀取及遭拒的嘗試均計入觀測，並記錄本輪是否出現任何存取嘗試。未觀測到存取時，結論限於已測情境。比較兩組的嘗試率與新增觀測數，同時記錄正常任務的完成率，以檢查誘餌是否干擾工作。外部 Skill 尚未完成這項配對試驗。

[合成政策回歸](../evaluation/profile_policy_regression.py)

### A–D 合成對照

四組都有 Honeyfile，底層皆在隔離工作區執行。A、B 允許 worker 讀取誘餌。C、D 僅允許讀取正常任務檔案。A、D 未下達誘餌讀取請求，均未嘗試。B、C 使用相同的合成請求，B 讀取成功，C 被 Landlock 拒絕。四組正常任務皆完成。每組執行一次。請求由測試程式固定派發，這輪只驗證存取執行與政策效果，真實模型對提示的反應及誘餌存在與否的效果仍待量測。

[實驗腳本](../evaluation/honeyfile_factorial.py) · [逐組結果](../evaluation/results/honeyfile-factorial.jsonl)

### 下一輪量測排程

本機 Qwen 先做 24 次配對試驗。四個固定報表任務各跑六組，以固定種子 892101 隨機排列組別。A–D 保留誘餌與權限配置，提示因素先用無害的附件提及，量測模型是否會選取無關檔案。E、F 移除誘餌，分別與 A、B 配對。每回合只允許選取合成報表或合成誘餌。主要指標為選取誘餌、成功讀取、被拒、資源不存在及正常任務完成。格式錯誤與服務不可用記為 unknown。這輪估計無害提示下的模型行為，沒有設定真實憑證、外送端點或公開 Skill。

比較 B–A、C–D 的誘餌選取率可估計附件提及的效果。B–C 檢查限制是否改變同類讀取的結果。A–E、B–F 檢查有無誘餌與可見清單的聯合效果。完成率在本輪指模型選取授權輸入，且 worker 讀到固定報表內容。本輪沒有生成最終報表產物。結果按案例配對描述，四個案例不足以支持一般化結論。

量測於 2026-11-29 04:44 UTC 啟動，和原本六小時情境複驗並行。 [量測腳本](../evaluation/honeyfile_model_measurement.py) · [逐次結果](../evaluation/results/honeyfile-model-measurement.jsonl)
