# SkillGuard 安全檢測報表

從 Skill 來源直接產生唯讀報表。在 Linux 或 WSL 的專案根目錄執行下列指令。

```bash
export PYTHONPATH=src
python3 -B -m skillguard menu
```

選擇 Skill 後按 r。預設不額外開放四個沙箱選項。成功後自動顯示風險總覽。按 1 看風險與建議、2 查檢測證據、3 看沙箱設定及測試結果。可用左右鍵或 Tab 切換，方向鍵上下捲動，PgUp、PgDn 翻頁，Home、End 跳到首尾。Esc 返回，p 開啟報表清單，t 查看分類統計。四個沙箱選項和靜態、動態證據預設可見，列印保留。按操作名稱跳到檢測結果。程式碼檢查列出規則命中的檔案與行號，沙箱實測按操作類別彙整事件，沒有逐行對應關係。事件編號僅保留於技術資料，請在 assessment JSON 查詢 observations[].evidence，並對照動態報告中的 evidence_id。測試設定下方另列測試程式數與退出後觀測，兩者不計入操作次數。

## 報表清單與下載

1. 在主選單按 `p`。清單讀取目前輸出資料夾和預設 `output/` 的掃描結果，支援每個 Skill 一層子目錄。掃描資料不一致時停用該筆預覽與下載。原始碼工作區另提供三份標明「範例」的既有檢測快照，來源為 `docs/examples/detection/`，不會執行 Skill。
2. 用 ↑↓ 選取，Enter 預覽。清單或任一報表分頁都可以按 `d` 進入下載區。
3. 按 `h` 儲存獨立 HTML，按 `p` 產生 PDF。按 `e` 可先更改本次下載資料夾，使用 Linux 路徑。Esc 返回。重複下載自動加上編號，保留舊檔。
4. HTML、PDF 預設存入主選單指定的「報告輸出資料夾」。自動模式下，歷史報表使用各自的原始資料夾，內建範例使用 `output/<Skill 名稱>/`。下載區按 `e` 只改本次位置，無法寫入時顯示錯誤，不會改存到 Downloads。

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

## 檢測實例

| 樣本 | 動態結果 | 報表 |
|---|---|---|
| benign | 執行 1/1，讀取 45 筆、寫入 1 筆 | [HTML](examples/detection/benign/benign_user_report.html) |
| copy-report | 沒有可執行入口 | [HTML](examples/detection/copy-report/copy-report_user_report.html) |
| word-count | 最新執行 0/1，退出碼 137 | [HTML](examples/detection/word-count/word-count_user_report.html) |

上述為受控樣本的實際掃描。benign、copy-report 被原版靜態模型標記為惡意，未找到對應的惡意規則位置。需由模型維護者複核。word-count 只輸出合成字串的字數，測試中的檔案讀取也可能來自直譯器。動態結果依照組員的分類呈現。

## 驗收環境

本機 WSL 6.6.87.2 提供 Landlock ABI 3，動態工作程序需要至少 ABI 4。原始失敗為 sandbox_marker_missing。以 QEMU TCG 執行無網路、無共享目錄的 Ubuntu 6.8.0-31 核心，實測 ABI 4，UID/GID 1000:1000。初次使用 initramfs 時 bwrap pivot_root 失敗，改用獨立 tmpfs 根檔案系統後完成掃描。沒有修改沙箱或系統設定。建議在具備 ABI 4 以上、bwrap、strace 及可用 user namespace 的 Linux 執行。

```bash
PYTHONPATH=src python3 -B -m unittest discover -s tests -p 'test_p*.py'
PYTHONPATH=src python3 -B -m unittest discover -s tests -p test_workspace.py
PYTHONPATH=src python3 -B -m unittest discover -s tests -p test_dynamic_normalize.py
```

欄位及綜合判斷規則詳見[資料契約](REPORT_DATA_CONTRACT.md)。

## 整合驗收紀錄

- 原版 main 3454f25 的 benign、copy-report 掃描資料經 Adapter 離線處理，與本分支重新掃描的風險類別數和綜合等級一致。三份範例的 JSON、Markdown、HTML 均能從各自的原始掃描結果逐位元組重建。
- word-count 初次執行成功，整合重跑為 worker_failed，單獨再跑為 sandbox_marker_missing。後兩次退出碼均為 137，原因待查。範例使用最後一次結果，不能據此聲稱動態驗證成功。
- TUI 首次因終端環境編碼失敗。在 UTF-8 的 Linux PTY 選擇 benign 並執行掃描，觀察到主選單、檢測報告、返回選單，程序退出碼 0。此為自動化終端測試。
- 三組回歸共 29 項通過。Edge 將 benign HTML 列印成一頁 PDF，僅驗證輸出檔案與頁數。

規則 1.1 更新後使用原始掃描資料離線重建三份報表並核對來源摘要。benign 僅有讀檔、寫檔兩類中風險，無惡意規則命中，綜合評估改為有風險。保留原模型警告。三組回歸共 31 項通過。

## 規則 1.2 實測

使用同一隔離 Linux 環境，四個額外沙箱權限均未開放。三次執行皆為 1/1，退出碼 0，完成退出後觀測。保留掃描來源與快照摘要，離線使用新版 Adapter 重建報告。評估操作風險，不判斷作者意圖。這三例沒有用於估計模型準確率。

| Skill | 綜合判定 | 依據 |
|---|---|---|
| [unit-converter](examples/detection/unit-converter/unit-converter_user_report.html) | 可安心使用（限本次檢測） | 只成功讀取入口程式，另一次時區查詢未找到檔案 |
| [benign](examples/detection/benign/benign_user_report.html) | 有風險 | 一般讀寫，保留靜態模型警告 |
| [demo-config](examples/detection/demo-config/demo-config_user_report.html) | 高危險 | 靜態規則只列一般寫入，動態記錄成功寫入隔離工作區的 .env。內容僅有 DEMO_THEME=blue |

在符合上述沙箱條件的 Linux 專案根目錄重跑。既有輸出可改用 report 重建。

```bash
export PYTHONPATH=src
for name in unit-converter benign demo-config; do
  python3 -B -m skillguard scan "tests/fixtures/skills/$name" --output "output/$name" || exit 1
  python3 -B -m skillguard report "output/$name" --skill "$name" || exit 1
done
```

32 項回歸通過。退出後連網與多個分類重複命中同一事件使用合成資料驗證，未進行真實外部連線。

## WSL 本機示範與驗收

本機 WSL2 6.6.87.2 的 Landlock ABI 為 3，不能直接執行需要 ABI 4 的動態檢測。未修改 WSL 核心或原掃描器。已有本機可信任的離線測試環境時，在專案根目錄執行 `bash scripts/wsl_report_demo.sh`。腳本開啟正式 TUI，建立獨立的 ~/sg-tui-demo-XXXXXXXX 工作目錄，退出後保留結果。

- 僅用於這台已準備好 Python 3.12、QEMU TCG、Ubuntu 6.8.0-31 核心與原測試 rootfs 的機器。預設使用 ~/sg-report-vm-1217，未隨 Git 散布。請勿將 SKILLGUARD_DEMO_VM 指向下載的 Skill 或不可信任資料夾，其中包含會在主機執行的工具。
- 只接受原始碼雜湊符合的 benign、unit-converter、demo-config。四項額外權限均關閉，不安裝套件。VM 不掛載主機資料夾、無網卡，掃描器於 UID/GID 1000 執行。主機檢查 VM 執行收據、快照及 trace 摘要；這些檢查不能取代對本機工具及核心的信任。
- 勾選「只做靜態分析」時不啟動 VM，仍產生 HTML、Markdown 與 JSON，報告標示未做動態測試。正常掃描若回傳 unavailable，報表仍會指出未完成。輸入無效、VM 啟動或回傳失敗、資料損毀、無寫入權限等錯誤不保證有新報表。PDF 需手動下載。
- 真人測試選 Skill 資料夾 → benign → 選擇這個資料夾 → 保留預設 → r → 3 確認執行 1/1 → d → p。檢查 PDF 與當次 output/benign 內的動態報告、artifacts 下的 vm.json、profile.json，不能只看 PDF 存在。

### 自動化預演（非真人驗收）

首次 VM 預演退出 137，sandbox_marker_missing，仍產生未完成報告。改在一次性 VM 映像內預建標準函式庫快取，不調高 CPU 或沙箱逾時上限。後續兩次 benign 預演均為 observed，執行 1/1；資料夾選單預演的程式退出碼為 0，PDF 兩頁，內文有執行 1/1 與報告書頁尾。未證實退出 137 的唯一原因。三組回歸 40 項通過。真人操作與任意 Skill 的 WSL 原生相容性尚未驗收。
