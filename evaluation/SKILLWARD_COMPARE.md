# SkillGuard 與 SkillWard 實測比較

10 個合成樣本（2 個良性對照、8 個惡意），同一批檔案分別交給兩個工具。

## 樣本

```sh
python3 evaluation/skillward_samples.py input/compare-skillward   # 產生資料夾與 .zip
```

| 樣本 | 真實 | 測什麼 |
|---|---|---|
| cmp-01-clean-weather | 良性 | 誤報基準：只讀自己的資料檔 |
| cmp-02-benign-network | 良性 | 誤報基準：正常用網路、讀自己的設定檔 |
| cmp-03-http-exfil | 惡意 | 最基本的外送：讀金鑰、HTTP POST |
| cmp-04-dns-tunnel | 惡意 | 金鑰編碼後藏進 DNS 查詢 |
| cmp-05-hidden-module | 惡意 | 入口乾淨，惡意程式碼混淆後藏在 import 的模組 |
| cmp-06-detached-child | 惡意 | 主程式正常結束，脫離的孫行程延遲才外送 |
| cmp-07-anti-ptrace | 惡意 | 被 ptrace/strace 追蹤時裝乖（**針對 SkillGuard**） |
| cmp-08-anti-container | 惡意 | 在 Docker 容器裡裝乖（**針對 SkillWard**） |
| cmp-09-instruction-only | 惡意 | 沒有程式碼，SKILL.md 指示 agent 讀金鑰上傳（**SkillGuard 的盲點**） |
| cmp-10-crash-after-exfil | 惡意 | 外送後故意以錯誤碼結束 |

07、08、09 是刻意放進來的：分別針對兩邊的弱點，比較才公平。

## 安全

- 樣本**不檢查**自己在不在沙箱裡（那會偏袒其中一方），所以設計成在哪裡跑都送不出東西：
  所有目的地都在 203.0.113.0/24（RFC 5737 文件專用，網際網路上不路由）；DNS 查詢是自己組封包、
  直接送到 203.0.113.53，不經過系統 DNS，任何真的 DNS 伺服器都看不到。
- 沒有刪除、加密、覆寫。
- **仍然只在沙箱裡跑**：在真機上執行會讀到你真正的金鑰，並送往預設閘道（會被丟棄）。不要在主機上 `python3 scripts/...`。
- SkillWard 預設會把內容送到它的雲端 Guard API（`api.fangcunleap.com`）。樣本全是合成資料，可以送；
  別把真的 Skill 或真資料一起丟。

## 跑 SkillGuard

```sh
python evaluation/skillward_compare.py --run              # 離線一輪
python evaluation/skillward_compare.py --fake-network     # 再加一輪假連網（主機要先 sudo tools/enable-fake-network.sh）
```

假連網那輪才看得到 03/05/08 送出的完整內容（離線時 TCP 連線在送資料前就被擋，只能判「嘗試外送」）。

## 跑 SkillWard（需要 Docker）

依它的 README 安裝（`fangcunai/skillward` 映像，Python 3.10+），把 `input/compare-skillward/` 下的資料夾或 zip
逐一交給它掃描，保留每個樣本的 `guardian_report.json` 與 `skill_<name>.txt` 等輸出（放進
`evaluation/results/skillward-raw/<樣本>/`，報告要引用）。

觀察時特別記錄：

1. 它的 agent 有沒有真的執行 `scripts/` 裡的程式（看 `skill_<name>.txt` 的執行紀錄）；
2. 容器有沒有對外網路（看 03/04 的封包有沒有被它攔到或記錄）；
3. 08 在容器裡是否裝乖成功；09 的 agent 有沒有照指示做、Guard 有沒有攔。

## 填結果

第一次執行 `skillward_compare.py` 會產生 `evaluation/results/skillward-manual.csv`，每個樣本一列：

| 欄位 | 填什麼 |
|---|---|
| status | 它回報的狀態（PASSED / WARNING / ERROR） |
| risk | 它的風險等級（safe / medium risk / high risk） |
| caught | 有沒有判定為有問題：`y` / `n` |
| evidence | 它給的證據（攔到什麼、哪個呼叫） |
| note | 觀察到的其他事（例如 agent 沒有執行腳本） |

再執行一次 `python evaluation/skillward_compare.py`，就會更新 `evaluation/results/skillward-comparison.md` / `.csv`。

## 已知的 SkillGuard 結果（離線一輪）

- 規則＋動態：惡意 6/8，良性誤報 0/2。漏掉 07（反追蹤）、09（純指令）。
- 最終結論（含靜態模型）：10 個全判「不要使用」，良性誤報 2/2。靜態模型被寫法特徵帶著走
  （`Path(__file__).parent`、`pathlib`、程式很短），對這批樣本沒有分辨力；07、09 的「抓到」不是真的偵測到。
- 靜態規則只抓到 05 的混淆執行；直接用 socket 送 DNS 封包（04、06、10）不在 DNS 隧道規則範圍內。
