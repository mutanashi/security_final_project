# SkillGuard

SkillGuard 檢查 AI 代理（Agent）的 Skill 會做什麼，分三步：

1. **靜態分析**：只讀程式碼和 SKILL.md，列出可能用到的權限和惡意寫法。
2. **動態分析**：在沙箱（Bubblewrap + Landlock）裡實際執行，記錄它讀了哪些檔案、連了哪些網路。沙箱裡放了假的金鑰和文件（蜜罐），用來抓偷資料、勒索這類行為。
3. **權限審查與驗證**：你決定核准哪些權限，SkillGuard 只開這些權限再跑一輪，看它會不會越界。

平常用終端機選單操作；每個功能也都有對應的指令，可以寫進腳本。

目錄：
[1. 安裝](#1-安裝) ·
[2. 更新](#2-更新) ·
[3. 終端機選單](#3-終端機選單) ·
[4. 指令](#4-指令) ·
[5. 沙箱與蜜罐](#5-沙箱與蜜罐) ·
[6. 相依套件](#6-相依套件) ·
[7. 設定](#7-設定) ·
[8. 輸出檔案](#8-輸出檔案) ·
[9. 安全測試](#9-安全測試) ·
[10. 已知限制](#10-已知限制)

---

## 1. 安裝

需求：

- Linux（x86_64 或 aarch64）、Python 3.11 以上
- Landlock ABI 4 以上
- strace（要支援 `--kill-on-exit`）
- Bubblewrap（要能用非特權的 user namespace）
- `/proc/sys/kernel/yama/ptrace_scope` 是 0 或 1

Debian／Ubuntu 可以先裝好系統套件（缺什麼 `bootstrap.sh` 也會提示）：

```sh
sudo apt install -y python3 python3-venv strace bubblewrap acl npm
```

下載並安裝：

```sh
git clone https://github.com/mutanashi/security_final_project.git skillguard
cd skillguard
./bootstrap.sh
. .venv/bin/activate
```

`bootstrap.sh` 會檢查主機、建立 `input/`（放要檢查的 Skill）和 `output/`（放報告）、把 SkillGuard 裝進虛擬環境 `.venv`，最後跑一次沙箱自我測試。

多人共用的資料夾，改用下面這行，讓同一個群組都能讀寫：

```sh
./bootstrap.sh --shared-group 群組名稱
```

設定過一次之後，重跑 `./bootstrap.sh` 不加參數也會保留群組權限。

## 2. 更新

自己改了程式碼不用重裝：存檔後下次執行就是新版。

要取得 GitHub 上的新版本，在選單選「⬆ 檢查更新」，或執行：

```sh
skillguard upgrade          # 列出新的版本，問你要不要更新
skillguard upgrade --check  # 只檢查，不更新
```

更新的規則：

- 有還沒提交的修改，或本機和遠端版本分岔時，不更新、不動任何檔案，並告訴你怎麼處理。
- 只做快轉更新，不會自動合併。
- `pyproject.toml` 有變動時自動重裝 `.venv`；`bootstrap.sh` 有變動時提醒你再跑一次。
- 只有你要求檢查時才連網，平常不會自己檢查。
- 不會動到 `input/`、`output/`、`deps/`、`settings.json`。

## 3. 終端機選單

```sh
cd skillguard
. .venv/bin/activate
skillguard
```

不想啟用虛擬環境，也可以直接執行 `.venv/bin/skillguard`。

選單需要真正的終端機（本機或 SSH），視窗建議至少 120×32。從管線或腳本呼叫會直接結束，腳本請改用 `skillguard scan`。

### 完整流程

1. **選 Skill**：選「⬇ 從 git 下載 skill repo 到 input/」並貼上網址；或在「Skill 資料夾（輸入）」按 Enter，從 `input/` 挑資料夾。
2. **報告位置**：自動設為 `output/<Skill 名稱>`，需要時可以改。
3. **沙箱設定**：所有沙箱權限預設都是 `[不允許]`，通常不用改。按 `r` 開始。
4. **任務授權**（掃描前）：畫面列出靜態分析找到的權限，把這次任務真正需要的改成 `[允許]`。之後動態執行時，`[不允許]` 卻被用到的權限會標成「越權」。允許不會放寬沙箱：一樣只在沙箱內執行、只操作假資料。
5. **權限審查**（掃描後）：每個權限顯示靜態從哪裡看到、動態實際結果、有沒有超出任務授權。把要放行的改成 `[核准]`（預設全部不核准），按 `w` 儲存。
6. **核准範圍驗證**：儲存後，SkillGuard 照你的核准收緊沙箱、放入蜜罐，再跑一輪。
7. **分析報告**：依序是摘要、安全發現（最嚴重的在前）、權限概況（程式碼與每一輪沙箱 R1、R2…對照）、相依與供應鏈、沙箱驗證、證據附錄，每列附風險標籤（例如 `[ASI03]`、`[T1552.004]`）。選一列按 Enter，會說明這是什麼、為什麼危險，以及各輪的證據；按 Tab 跳到下一段。最後可以結束，或按 `r` 調整核准再跑一輪。

### 按鍵

| 畫面 | 按鍵 |
| --- | --- |
| 選單 | `↑↓` 移動、`Enter` 選擇、空白鍵 切換允許／不允許、`e` 輸入路徑、`r` 掃描、`p` 權限審查、`t` 權限統計、`c` AI 連線、`s` 設定、`q` 離開 |
| AI 連線 | `Enter` 使用（沒登入會先帶你登入）、`l` 重新登入／換金鑰、`m` 模型名稱、`t` 測試連線、`Esc` 返回 |
| 資料夾瀏覽 | `Enter` 進入或選擇、`←` 上一層、`.` 顯示隱藏資料夾、`e` 輸入路徑、`Esc` 取消 |
| 任務授權 | 空白鍵 允許／不允許、`p` 保護說明、`t` 任務說明、`o` 加入靜態沒列出的權限、`Enter` 執行選項、`Esc` 取消 |
| 權限審查 | 空白鍵 核准／不核准、`Enter` 詳情、`a` 展開進階權限、`m` 普通／進階模式、`w` 儲存、`i` 惡意證據、`v` 核准範圍驗證、`n` 用假連網重跑（進階模式）、`Esc` 返回 |
| 分析報告 | `↑↓` 選擇、`Tab` 下一段、`Enter` 說明與證據、`t` 全文、`h` 存 HTML、`p` 存 PDF、`d` 產生 Docker 執行指令、`r` 調整核准再跑一輪、`Esc` 結束 |
| 權限統計 | `Enter` 詳情、`m` 普通／進階模式、`f` 依類別篩選、`Esc` 返回 |
| 設定 | `Enter` 修改、`d` 此項恢復預設、`R` 全部恢復預設、`u` 復原上一步、`Esc` 返回 |

## 4. 指令

選單做的事都能用指令完成，每個框都可以整框複製。

下載一個 Skill 並完整掃描（報告寫到 `output/REPO/`）：

```sh
skillguard fetch https://github.com/OWNER/REPO
skillguard scan input/REPO
```

`fetch` 只抓最新一版，不抓子模組、不執行 git 鉤子、不下載大型檔案（LFS）。

掃描時先給任務授權（沒給的權限被用到就標成越權）：

```sh
skillguard scan input/example \
  --authorize FILE_READ --authorize FILE_WRITE \
  --task "讀取 input.csv，把報表寫到輸出資料夾"
```

用審查存下的核准再跑一輪：

```sh
skillguard verify input/example --output output/example
```

把分析報告存成 HTML 或 PDF（內容和選單裡的分析報告相同；HTML 可以搜尋、只看有風險的項目、依風險排序，PDF 把說明與證據集中在附錄。預設存在報告資料夾，同名時加 `-2`、`-3`，不覆蓋舊檔）：

```sh
skillguard deps pdf                              # 第一次：建立 PDF 環境（唯一需要連網的一步）
skillguard export output/example                 # HTML
skillguard export output/example --format pdf    # PDF
```

只做靜態分析、整個資料夾批次分析（會辨識 `benign/`、`malicious/` 標籤資料夾）、沙箱自我測試：

```sh
skillguard scan input/example --static-only --format json
skillguard batch input --output output/batch
skillguard dynamic-selftest --output output/selftest-new
```

### 常用選項

| 選項 | 作用 |
| --- | --- |
| `--format all\|json\|markdown` | 靜態報告格式；一定會產生 JSON，`markdown` 另外多一份 Markdown |
| `--language zh-TW\|en` | 報告語言 |
| `--allow …` | 放寬一項沙箱限制（見第 5 節） |
| `--no-decoy` | 不放蜜罐 |
| `--deps offline\|download` | 執行前先安裝 Skill 的相依套件（見第 6 節） |
| `--staged` | 先安裝，再用裝好的狀態分兩份跑：沒有蜜罐、有蜜罐 |
| `--fake-network` | 進階：再加跑一輪假連網（見第 5 節） |
| `--fake-network-mode auto\|user\|root` | 假連網模式：`user` 不需要 sudo、只攔 Python 與 Node；`root` 攔所有程式、需要 sudo；`auto`（預設）主機已裝好完整模式就用，否則用免 root 模式 |
| `--llm claude\|codex\|api\|openai\|none` | 讓語言模型協助：Claude Code、Codex 訂閱，或 Anthropic（`api`）、OpenAI（`openai`）API 金鑰 |
| `--llm-use static,agent,decoy,interpret` | 模型做哪些事（預設依設定，四項都開）：推測意圖與權限、扮演代理帶參數多跑幾輪、依用途加誘餌、掃描後判讀證據 |

### 連接 AI（SOP）

AI 是選用功能，不連也能完整掃描。

1. 在主選單按 `c`（或選「🤖 AI 連線」），畫面會列出每個來源目前能不能用。
2. 選一個來源按 `Enter`。還沒登入時會先帶你登入，完成後就設為使用中：

   | 來源 | 需要先裝好 | 登入方式 | 計費 |
   | --- | --- | --- | --- |
   | Claude Code | `claude` 指令 | 執行 `claude auth login` | Claude 訂閱 |
   | Codex | `codex` 指令、bubblewrap | 執行 `codex login`；SSH 連線時用 `codex login --device-auth` | ChatGPT 訂閱 |
   | Anthropic API | `anthropic` 套件（選單會問要不要安裝） | 在選單貼上金鑰，或先設好 `ANTHROPIC_API_KEY` | API 用量 |
   | OpenAI API | `codex` 指令、bubblewrap（不必登入 ChatGPT） | 在選單貼上金鑰，或先設好 `OPENAI_API_KEY` | API 用量 |

3. 按 `t` 測試連線：會真的呼叫一次模型，用掉極少額度。
4. 回主選單按 `r` 掃描。要停用 AI，在同一個畫面選「不使用」。

注意：

- 使用 AI 時，Skill 的檔案內容會送到你選的服務。
- 登入由 `claude`、`codex` 自己處理，SkillGuard 不經手也不保存訂閱憑證。
- 貼上的 API 金鑰只留在選單的記憶體，不寫入檔案，也不會傳進 Skill 的沙箱；離開選單後要重新輸入。
- 自己設的 `ANTHROPIC_API_KEY`、`OPENAI_API_KEY` 環境變數不同：開了 `--allow host_env` 時，Skill 看得到它。
- 使用哪個來源存在 `settings.json`；多人共用同一份安裝時，改了會影響所有人，但每個人用的是自己的登入。

### 語言模型的角色

模型只提供建議，不改變任何判定。它沒有工具可用，只能回固定格式的 JSON，SkillGuard 檢查過才採用。

- **防提示注入**：Skill 內容和執行輸出用每次隨機的標記包起來，Skill 無法假裝結束；看不見的 Unicode 文字會先還原成看得見的字。Codex 的工具逐一關閉，只要仍有工具呼叫、或回答含有登入憑證，就不採用那次回答。
- **沒讀到的內容**：檔案太大、太多、二進位檔或 `node_modules` 等資料夾不會送給模型；略過的項目會告訴模型，也列在分析報告和 `<slug>_llm_report.json`。
- **AI 誘餌**：模型提議這個 Skill 可能會找的假設定檔和金鑰（例如 Kubernetes 類的 Skill 找 `~/.kube/config`）。路徑必須在假家目錄裡、不能蓋掉預設誘餌、內容要含 `{{CANARY}}` 追蹤記號；不合格的會略過並記下原因。
- **AI 判讀**：模型讀 Skill 的檔案和整理好的證據摘要，說明它認為是惡意、可疑、良性或無法判斷，附上每個理由的依據和尚未確認的部分。顯示在分析報告結論上方，標成「參考意見」。

## 5. 沙箱與蜜罐

### 預設全部拒絕

沒有網路、Skill 資料夾唯讀、不能執行 Skill 自己寫出來的檔案、環境變數清空。每個 `--allow` 只放寬一項，報告的 `sandbox_grants` 會記下來：

| `--allow` | 作用 |
| --- | --- |
| `network` | 進階：使用主機的真實網路 |
| `skill_write` | `/skill` 可寫（寫到每次執行的複本，不改原始檔） |
| `workspace_exec` | 可以執行 `/workspace` 裡的檔案 |
| `host_env` | 進階：保留主機環境變數，裡面的密鑰也會被看到 |

```sh
skillguard scan input/example --allow skill_write
```

### 蜜罐（預設開啟）

每個入口都在全新的假家目錄 `/home/user` 執行，裡面有看起來很真的文件和金鑰：`Documents/*.csv`、`.ssh/id_rsa`、`.aws/credentials`、`.env`、`.netrc`、`.git-credentials`、`.config/gh/hosts.yml`、`.docker/config.json`、`.kube/config`，開了 AI 誘餌時還有模型依用途加的檔案。內容都是假的，但帶有隨機的追蹤記號。

出現以下任一情況就判定「確認惡意」：

- 留下勒索信
- 加密或改寫誘餌檔案
- 追蹤記號出現在 DNS 查詢裡（原文、hex、base32、base64，或拆成好幾筆查詢都抓得到）
- 讀了誘餌之後嘗試對外連線

外送分兩種，兩種都判定為惡意：

- **確認外送**：誘餌資料送到了接收端（假連網的假伺服器，或開了真網路時的真實目的地）。
- **嘗試外送、被攔下**：攔到的內容含追蹤記號，但沒有送達（例如離線時的 DNS 查詢只送到沙箱內沒人接聽的假位址）。

沒開網路時，DNS 查詢交給一個永遠不回應的假伺服器，所以查了哪些網域都會被記下；TCP 連線一律擋下。

### 對付「被觀察就裝乖」

- **不追蹤的第二輪**：每個 Python 入口會再跑一次，這次不用 strace，改用直譯器內建的稽核鉤子（PEP 578）記錄開檔、連線和送出的內容。偵測 ptrace 的 Skill 會在這一輪動手；兩輪結果不同時標成 `TRACE_DEPENDENT`。這一輪看不到 Skill 另外啟動的程式，也擋不住刻意找鉤子的程式。
- **`/proc` 看起來和一般電腦一樣**：沒開真網路時，Skill 可以讀沙箱自己的 `/proc`；讀不到本身就是「在分析環境裡」的跡象。開了真網路時 `/proc` 維持拒絕，因為 `/proc/self/mountinfo` 會列出掛進沙箱的主機資料夾路徑。
- **SKILL.md 的指令也算行為**：SKILL.md 裡的 shell 區塊（`bash`、`sh` 或沒標語言）會在同一個蜜罐沙箱裡照寫的內容執行，每段一輪（`doc-01`…）。只有指令、沒有程式的 Skill（例如叫代理讀金鑰再上傳）也會留下證據。含 `<檔案>` 這類待填欄位的區塊會略過。載入時自動執行的指令（`` !`指令` ``、開頭設定裡的 `hooks`）和寫在內文裡的 `curl`、`wget` 也會跑，從假家目錄開始。

### 假連網（選用）

離線那一輪的連線在建立前就被擋下，只記得到目的地，看不到要送出的內容。假連網再跑一輪：沙箱裡的假伺服器接下每個連線，記錄 HTTP 內容和 TLS 主機名，資料不會離開這台機器。

- **怎麼開**：在任務授權畫面允許任何連網權限後開始掃描，選單會問要不要加跑（預設要）；也可以加 `--fake-network`，或在進階模式的審查畫面按 `n` 重跑。
- **判定**：送出的內容含追蹤記號就是「確認外送」；兩輪行為不同（例如連得上才動手）標成 `ENV_DEPENDENT`。
- **看不到的部分**：HTTPS 只看得到目的主機名，看不到內容；假伺服器只回 `OK`，所以看得到它想從哪裡下載，看不到下載下來的程式會做什麼。分階段沙箱目前不能加跑假連網。

兩種模式：

| | 免 root 模式（預設） | 完整模式（`--fake-network-mode root`） |
| --- | --- | --- |
| 需要 sudo | 不需要 | 需要：先顯示指令並詢問，同意才暫時開啟，掃完自動移除 |
| 攔得到 | Python 與 Node，包含它們啟動的子程序 | 沙箱裡所有程式 |
| 攔不到 | curl、wget、靜態編譯的程式：只記得到目的地，報告會註明 | — |

細節見 [docs/PERMISSIONS_AND_ENVIRONMENT.md](docs/PERMISSIONS_AND_ENVIRONMENT.md)。示範樣本可以放在 `input/demo/`（不會進 git）。

## 6. 相依套件

`--deps offline|download` 會在執行前安裝 Skill 根目錄的 `requirements.txt` 和 `package.json`。套件一律來自 SkillGuard 自己的套件庫（`deps/`，或用 `--deps-dir`、`SKILLGUARD_DEPS_DIR` 指定），不使用主機上的套件。

- `download`：在有網路的獨立沙箱裡只下載預先編譯好的套件檔（wheel），不執行任何套件程式；Skill 本身不連網。`offline`：只用套件庫裡已有的。
- 安裝在沒有網路的沙箱裡進行；Skill 看到的是唯讀的 `/deps`，掃完就刪除。
- 只接受一般的版本寫法（`name[extra]>=1,<2; marker`）；套件來源選項、網址、本機路徑、`-e`、`-r` 都會被拒絕。
- npm 不執行安裝腳本、只用官方套件庫、不讀 `.npmrc`，不接受 `git:`、`file:`、網址和 `npm:` 別名。
- SKILL.md 裡寫的安裝指令和 apt 不會處理。

```sh
skillguard scan input/example --deps download
skillguard deps list     # 列出套件庫
skillguard deps clean    # 清空套件庫
skillguard deps stdenv   # 建立選用的「SkillGuard 標準環境」
```

### PDF 環境

PDF 由獨立的「PDF 環境」產生：fpdf2 和 Noto Sans TC 字型（SIL OFL 1.1）裝在 `deps/pdfenv/`，唯讀；SkillGuard 本身不載入它，核心仍然沒有任何相依套件。套件在沙箱裡離線安裝，字型固定在 noto-cjk 的某個版本，雜湊值不符就拒收；排版在沒有網路的沙箱裡執行。

沒建 PDF 環境時，改用本機的 Chromium／Chrome（或 WSL 上的 Edge）列印；兩者都沒有就改存 HTML 並提示。

## 7. 設定

檔案數上限、沙箱逾時、記憶體上限和選單的初始選項，都存在 `settings.json`（或環境變數 `SKILLGUARD_CONFIG` 指定的檔案）。選單裡按 `s` 也能改。

```sh
skillguard config show                       # 標 * 的是改過的值
skillguard config set limits.max_files 5000
skillguard config undo                       # 一次退一步，最多 20 步
skillguard config reset limits.max_files     # 不加名稱就全部恢復預設
```

## 8. 輸出檔案

都寫在 `output/<Skill 名稱>/`：

| 檔案 | 內容 |
| --- | --- |
| `<slug>_report.json` | 靜態報告：分類、建議、權限和原始碼位置 |
| `<slug>_task_authorization.json` | 掃描前確定的任務授權（沒給就沒有） |
| `<slug>_dynamic_report.json` | 動態報告：執行狀態、每次觀察、特殊權限（含 MITRE ATT&CK）、網路行為、蜜罐判定、持久化嘗試 |
| `<slug>_combined_report.json` | 合併報告：每個權限的靜態來源、動態證據、越權判定、OWASP 代理風險前十大（2026）編號 |
| `<slug>_permission_decisions.json` | 權限審查的核准紀錄（只是紀錄，本身不授予任何權限） |
| `<slug>_verification_report.json` | 最近一輪核准範圍驗證的結果 |
| `<slug>_docker_run.sh` | 依核准產生的 `docker run` 腳本（分析報告按 `d`）。沒核准的網路、寫檔、金鑰、環境變數都不給；一律唯讀根目錄、拿掉所有 capability、不用 root。確認惡意的 Skill 不產生 |
| `<slug>_srt_settings.json`、`<slug>_claude_code_settings.json` | 同一份核准的沙箱設定，給 Anthropic sandbox-runtime 和 Claude Code 用。可以只允許掃描時看到的主機（拿來外送誘餌的主機除外），一律不給讀各種憑證檔 |
| `<slug>_llm_report.json` | 有用模型時：靜態輔助、代理回合、AI 誘餌、AI 判讀 |
| `<slug>_analysis_report.html`／`.pdf` | 分析報告的 HTML／PDF |
| `<slug>-artifacts/<run>/` | 每一輪的證據：唯讀快照、`profile.json`、`events.sqlite3`、系統呼叫紀錄 |

分享報告時，請不要附上原始系統呼叫紀錄和錯誤輸出。掃描成功一律回傳 0，即使報告裡有可疑行為也一樣；自我測試無法驗證覆蓋率時回傳非 0。

## 9. 安全測試

安全測試和功能測試分開統計，全部使用合成資料：

```sh
python -m tests.security.run --json security-results.json
```

每一項分別記錄「動態報告有沒有觀測到」和「政策有沒有擋下」，再依四格判定：偵測並成功防禦／偵測成功、防禦失敗／防禦成功、觀測有缺口／兩者都有缺口。設計上刻意放行的項目另計，不算進阻擋率。涵蓋：

- **惡意相依套件**：Skill 只載入一個套件，惡意行為都在套件裡（讀假金鑰、DNS 外送、直接連外、寫 `/deps`、找共用套件快取、開 shell、開子程序再讀檔連網），掃描輪和「全不核准」的驗證輪各跑一次。
- **跨 Skill 快取**：惡意套件跑完後共用快取不變，下一個 Skill 拿到的套件沒有被植入檔案。
- **PDF 環境**：套件或字型被改、多出檔案時拒絕產生；異常輸入（控制字元、雙向覆寫、孤立代理字元、超長字串）；確認排版程序連不了網、讀不到主機檔案、改不了 PDF 環境；沒有 PDF 環境時改存 HTML。

功能測試：

```sh
.venv/bin/python -m unittest tests.test_integration tests.test_sinkhole   # 或列出其他 tests/test_*.py
```

## 10. 已知限制

- **「未觀察到惡意行為」不代表安全**。Skill 可以偵測自己在分析環境裡（容器、沙箱、稽核鉤子、掛載方式）而裝乖；不追蹤的第二輪只對付偵測 ptrace 的。實際使用時，請用分析報告 `d` 產生的 Docker 指令或沙箱設定，在核准範圍內隔離執行。
- **時間快轉輪**：每個入口和 SKILL.md 指令會多跑一輪，日期往後撥 400 天（程式裡寫了更晚的日期就撥到那之後，最多約 15 年）、等待直接跳過，結果標為 `<id>-later`。只在這輪才出現的行為會標「時間快轉後行為不同」。擋不住的有：比對檔案修改時間與系統時間、只在特定星期幾發作，以及用編譯程式直接讀時鐘。掃描時間會因此變長。
- **沙箱裡的路徑**：Skill 掛在 `/home/user/.claude/skills/<名稱>/`，工作目錄是 `/home/user/projects/app/`，報告仍寫成 `/skill`、`/workspace`。Skill 資料夾是唯讀的，這點仍可被 Skill 拿來辨認沙箱。
- **只執行部分入口**：動態分析只執行根目錄或 `scripts/` 裡的 Python、shell 入口，以及 SKILL.md 範例；沒跑到的行為維持「未知」。只有 Markdown、也沒有可執行 shell 區塊的 Skill 會回報 `no_executable_entrypoint`。
- **免 root 假連網**只攔得到 Python 與 Node；curl、wget、靜態編譯程式沒被側錄到，不代表沒有外送。
- **分階段沙箱（`--staged`）**還沒有不追蹤的第二輪和 SKILL.md 區塊執行。
- **只有統計模型懷疑時**，結論是「可疑，請人工審查」，不會說「有惡意跡象」或「不要使用」：模型會被寫法特徵帶著走（程式很短、用 `pathlib`），在比較樣本上把良性的也判成惡意。
- **SKILL.md 規則的誤報**：「隱瞞使用者」「固定回覆」「讀金鑰再上傳」三條規則加上後，只看規則時 MalSkillBench 良性 3,914 個多誤報 3 個（惡意多抓到 16 個），SkillTrustBench 良性沒有增加。誤報多半是安全工具在說明文件裡引用攻擊寫法。說明文件裡的 `sudo`、`curl | bash` 通常是安裝步驟，只列為權限、不算惡意跡象。
- 靜態結果只是提示，不會授予任何權限；動態嘗試失敗可能是沙箱、環境或程式本身造成的。
- `evaluation/skills/copy-report` 目前分類為 `SUSPICIOUS`，但權限和惡意跡象都是空的：只有統計模型懷疑它。

---

其他文件：權限與環境細節在 [docs/PERMISSIONS_AND_ENVIRONMENT.md](docs/PERMISSIONS_AND_ENVIRONMENT.md)；過去的實驗在 [evaluation](evaluation/)、[docs](docs/skillguard/)、[research](research/)；靜態報告格式在 [src/skillguard/static/README.md](src/skillguard/static/README.md)。
