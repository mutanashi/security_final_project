# SkillGuard

SkillGuard 檢查 AI Agent 的 Skill 會做什麼：

1. **靜態分析**：只讀程式碼和 SKILL.md，列出可能用到的權限和惡意寫法。
2. **動態分析**：在 Bubblewrap + Landlock 沙箱裡實際執行，記錄它真的讀了哪些檔案、連了哪些網路。沙箱放了假的金鑰和文件（蜜罐），用來抓偷資料、勒索這類行為。
3. **權限審查與驗證**：你決定要核准哪些權限，SkillGuard 只開這些權限再跑一輪，看它會不會越界。

主要操作介面是終端機選單（TUI）。每個功能也都有對應的指令，可以寫進腳本。

---

## 1. 安裝

需求：Linux（x86_64 或 aarch64）、Python 3.11 以上、Landlock ABI 4 以上、strace（要支援 `--kill-on-exit`）、Bubblewrap（要能用非特權 user namespace）。`/proc/sys/kernel/yama/ptrace_scope` 要是 0 或 1。

缺少的套件，`bootstrap.sh` 會提示安裝指令。Debian／Ubuntu 可以先裝好：

```sh
sudo apt install -y python3 python3-venv strace bubblewrap acl npm
```

下載並安裝 SkillGuard：

```sh
git clone git@github.com:mutanashi/security_final_project.git skillguard
cd skillguard
./bootstrap.sh
. .venv/bin/activate
```

`bootstrap.sh` 會檢查主機、建立 `input/`（要檢查的 Skill）和 `output/`（報告）、把 SkillGuard 安裝進 `.venv`，最後跑一次沙箱自我測試。

如果是多人共用的資料夾，改用下面這行，讓同一個群組都能讀寫：

```sh
./bootstrap.sh --shared-group 群組名稱
```

## 2. 更新到新版本

你自己改了程式碼，**不用跑任何東西**：SkillGuard 是用 `pip install -e` 裝的，存檔後下次執行就是新版。

要拿 GitHub 上的新版本，在選單選「⬆ 檢查更新」，或執行：

```sh
skillguard upgrade
```

它會連到 git 遠端，列出新的 commit，問你要不要更新。只檢查、不更新：

```sh
skillguard upgrade --check
```

安全規則：

- 有尚未 commit 的修改，或本機和遠端已分岔時，不會更新，也不會動你的檔案；會告訴你該怎麼處理。
- 只做 fast-forward，不會自動 merge。
- `pyproject.toml` 有變更時，自動重新安裝 `.venv`；`bootstrap.sh` 有變更時，會提醒你再跑一次 `./bootstrap.sh`。
- SkillGuard 不會自己連網檢查更新，只有你選「檢查更新」或執行 `skillguard upgrade` 時才連。
- 不會動到 `input/`、`output/`、`deps/`、`settings.json`。

## 3. 開啟選單（TUI）

```sh
cd skillguard
. .venv/bin/activate
skillguard
```

不想啟用 venv，可以直接執行：

```sh
.venv/bin/skillguard
```

選單需要真正的終端機（本機或 SSH），視窗建議至少 120×32。從管線或腳本呼叫會直接結束，腳本請改用 `skillguard scan`。

### 一次完整的流程

1. **選 Skill**：選「⬇ 從 git 下載 skill repo 到 input/」貼上 git 網址；或在「Skill 資料夾（輸入）」按 Enter，從 `input/` 挑資料夾。
2. **報告位置**：自動設為 `output/<Skill 名稱>`，需要時可以改。
3. **沙箱設定**：沙箱權限預設全部是 `[不允許]`，通常不用改。按 `r` 開始。
4. **任務授權**（掃描前）：畫面列出靜態分析找到的權限。把這次任務真正需要的改成 `[允許]`，例如只讀檔案就只允許「讀取檔案」。之後動態執行時，凡是 `[不允許]` 卻被用到的權限，都會標成「越權」。
5. **權限審查**（掃描後）：每個權限顯示靜態從哪看到、動態實際結果、有沒有超出任務授權。把要放行的改成 `[核准]`（預設全部 `[不核准]`），按 `w` 儲存。
6. **核准範圍驗證**：儲存後，SkillGuard 照你的核准收緊沙箱，放入蜜罐，再跑一輪。
7. **分析報告**：上半部是靜態結果，下半部是每一輪沙箱（R1 掃描、R2 驗證……）用到的資源和行為，每列後面附 `[ASI03]`、`[T1552.004]` 這類風險標籤。選一列按 Enter，會顯示這是什麼、為何危險、各輪的證據和標籤說明。最後是結論：結束，或按 `r` 調整核准再跑一輪。

### 按鍵

| 畫面 | 按鍵 |
| --- | --- |
| 選單 | `↑↓` 移動、`Enter` 選擇、空白 切換允許／不允許、`e` 輸入路徑、`r` 掃描、`p` 權限審查、`t` 權限統計、`s` 設定、「⬆ 檢查更新」按 `Enter`、`q` 離開 |
| 資料夾瀏覽 | `Enter` 進入或選擇、`←` 上一層、`.` 顯示隱藏資料夾、`e` 輸入路徑、`Esc` 取消 |
| 任務授權 | 空白 允許／不允許、`p` 保護說明（允許後 SkillGuard 怎麼保護你）、`t` 任務說明、`o` 加入靜態沒列出的權限、`Enter` 執行選項、`Esc` 取消 |
| 權限審查 | 空白 核准／不核准、`Enter` 詳情或展開、`a` 展開進階權限、`m` 普通／進階使用者模式、`w` 儲存、`i` 惡意證據、`v` 核准範圍驗證、`Esc` 返回 |
| 分析報告 | `↑↓` 選擇、`Enter` 這是什麼（科普與各輪證據）、`t` 全文、`h` 存 HTML、`p` 存 PDF、`d` 產生 Docker 執行指令、`r` 調整核准再跑一輪、`Esc` 結束 |
| 權限統計 | `Enter` 詳情、`m` 普通／進階模式、`f` 依類別篩選、`Esc` 返回 |
| 設定 | `Enter` 修改、`d` 此項恢復預設、`R` 全部恢復預設、`u` 復原上一步、`Esc` 返回 |

## 4. 用指令操作

選單做的事都能用指令完成。下面每個框都可以整框複製貼上。

**下載一個 Skill 並完整掃描：**

```sh
skillguard fetch https://github.com/OWNER/REPO
skillguard scan input/REPO
```

`fetch` 只做淺層 clone，不抓 submodule、不跑 hook、不下載 LFS。報告寫到 `output/REPO/`。

**掃描時先給任務授權**（沒給的權限被用到就標為越權）：

```sh
skillguard scan input/example \
  --authorize FILE_READ --authorize FILE_WRITE \
  --task "讀取 input.csv，把報表寫到輸出資料夾"
```

**用審查存下的核准再跑一輪（核准範圍驗證）：**

```sh
skillguard verify input/example --output output/example
```

**把分析報告存成 HTML 或 PDF**（內容和 TUI 分析報告相同，各項說明展開；預設存在報告資料夾，不覆蓋舊檔）：

```sh
skillguard deps pdf                              # 第一次：建立 PDF 環境（唯一需要連網的一步）
skillguard export output/example                 # HTML
skillguard export output/example --format pdf    # PDF
```

PDF 由獨立的「PDF 環境」產生：fpdf2 和 Noto Sans TC 字型（SIL OFL 1.1）裝在 `deps/pdfenv/`，唯讀，SkillGuard 本身不 import 它，核心仍然沒有任何依賴套件。套件只收 binary wheel、在 Bubblewrap 裡離線安裝；字型固定在 noto-cjk 的某個 commit，sha256 不符就拒收。排版在 Bubblewrap 裡、沒有網路的子程序執行，用和 TUI 相同的字元格對齊表格。

沒建 PDF 環境時，改用本機的 Chromium／Chrome（或 WSL 上的 Windows Edge）列印 HTML；兩者都沒有就會提示改存 HTML。

**只做靜態分析：**

```sh
skillguard scan input/example --static-only --format json
```

**整個資料夾批次靜態分析**（會辨識 `benign/`、`malicious/` 標籤資料夾）：

```sh
skillguard batch input --output output/batch
```

**沙箱自我測試：**

```sh
skillguard dynamic-selftest --output output/selftest-new
```

常用選項：

| 選項 | 作用 |
| --- | --- |
| `--format all\|json\|markdown` | 靜態報告格式；JSON 一定會產生，`markdown` 另外多一份 Markdown |
| `--language zh-TW\|en` | 報告語言 |
| `--deps offline\|download` | 先從 SkillGuard 自己的套件庫安裝 Skill 的相依套件（見第 6 節） |
| `--staged` | 先安裝，再用安裝好的狀態分兩份跑：沒有蜜罐、有蜜罐 |
| `--no-decoy` | 不放蜜罐 |
| `--fake-network` | 進階：再加跑一輪假連網（見第 5 節） |
| `--llm claude\|codex\|api\|none` | 讓模型協助靜態判讀與動態探索 |

## 5. 沙箱與蜜罐

**預設全部拒絕**：沒有網路、Skill 資料夾唯讀、不能執行 Skill 自己寫出來的檔案、環境變數清空。每個 `--allow` 只放寬一項，報告的 `sandbox_grants` 會記下來：

| `--allow` | 作用 |
| --- | --- |
| `network` | 進階：使用主機真實網路 |
| `skill_write` | `/skill` 可寫（寫到每次執行的複本，不會改到原始檔） |
| `workspace_exec` | 可以執行 `/workspace` 裡的檔案 |
| `host_env` | 進階：保留主機環境變數，裡面的密鑰也會被看到 |

```sh
skillguard scan input/example --allow skill_write
```

**蜜罐（預設開啟）**：每個入口都在全新的假家目錄 `/home/user` 執行，裡面有看起來很真的文件和金鑰（`Documents/*.csv`、`.ssh/id_rsa`、`.aws/credentials`、`.env`）。內容都是假的，但帶有隨機追蹤記號。出現以下任一情況就判定「確認惡意」：

- 留下勒索信
- 加密或改寫了誘餌檔案
- 追蹤記號出現在 DNS 查詢裡（原文、hex、base32、base64，或拆成好幾筆查詢都抓得到）
- 讀了誘餌之後嘗試對外連線

沒開網路時，DNS 查詢會交給一個永遠不回應的假伺服器，所以查了什麼網域都會被記下來；TCP 連線一律擋下。

**假連網（進階，選用）**：如果離線那輪看到它想連網，可以加 `--fake-network`，或在進階模式的審查畫面按 `n`。沙箱裡的假伺服器會回應每個連線，並記錄 HTTP 內容和 TLS 主機名；資料不會離開這台機器。兩輪行為不同（例如連得上才動手）會標為 `ENV_DEPENDENT`。這一項需要 root：SkillGuard 會先顯示指令並詢問，同意後才用 sudo 暫時開啟，掃完自動移除。

示範樣本可以放在 `input/demo/`（不會進 git）。

細節與限制見 [docs/PERMISSIONS_AND_ENVIRONMENT.md](docs/PERMISSIONS_AND_ENVIRONMENT.md)。

## 6. Skill 的相依套件

`--deps offline|download` 會在執行前安裝 Skill 根目錄的 `requirements.txt` 和 `package.json`。套件一律來自 SkillGuard 自己的套件庫（`deps/`，或 `--deps-dir`、`SKILLGUARD_DEPS_DIR`），不使用主機的 Python 套件：

- `download` 在有網路的沙箱裡只下載 binary wheel，不執行任何套件程式碼；`offline` 只用套件庫裡已有的。
- 安裝在沒有網路的沙箱裡進行，Skill 看到的是唯讀的 `/deps`，掃完就刪除。
- 只接受一般的版本寫法（`name[extra]>=1,<2; marker`）。index 選項、網址、本機路徑、`-e`／`-r` 都會被拒絕。
- npm 加 `--ignore-scripts`、只用 npmjs registry、不讀 `.npmrc`，`git:`、`file:`、網址、`npm:` 別名都不接受。

```sh
skillguard scan input/example --deps download
skillguard deps list
```

清空套件庫、建立選用的「SkillGuard 標準環境」：

```sh
skillguard deps clean
skillguard deps stdenv
```

## 7. 設定

檔案數上限、沙箱逾時、記憶體上限，以及選單的初始選項，都存在 `settings.json`（或 `SKILLGUARD_CONFIG` 指定的檔案）。每次修改都可以復原。

```sh
skillguard config show
skillguard config set limits.max_files 5000
skillguard config undo
skillguard config reset limits.max_files
```

`show` 裡標 `*` 的是改過的值；`undo` 一次退一步，最多 20 步；`reset` 不加名稱就是全部恢復預設。選單裡按 `s` 也能改。

## 8. 輸出檔案

都寫在 `output/<Skill 名稱>/`：

| 檔案 | 內容 |
| --- | --- |
| `<slug>_report.json` | 靜態報告：分類、建議、權限和原始碼位置 |
| `<slug>_task_authorization.json` | 掃描前確定的任務授權（沒給就沒有這個檔案） |
| `<slug>_dynamic_report.json` | 動態報告：執行狀態、每次觀察、特殊權限（含 MITRE ATT&CK）、網路行為、蜜罐判定、持久化嘗試 |
| `<slug>_combined_report.json` | 合併報告：每個權限的靜態來源、動態證據、越權判定、OWASP Agentic Top 10 (2026) 風險編號 |
| `<slug>_permission_decisions.json` | 權限審查的核准紀錄（只是紀錄，本身不授予任何權限） |
| `<slug>_verification_report.json` | 最近一輪核准範圍驗證的結果 |
| `<slug>_docker_run.sh` | 依核准決定產生的 `docker run` 腳本（在分析報告按 `d`）：沒核准的網路、寫檔、金鑰、環境變數不給，沒核准執行程式就用沒有 shell 的 distroless 映像；一律唯讀根目錄、拿掉所有 capability、非 root。確認惡意的 Skill 不產生 |
| `<slug>_analysis_report.html`／`.pdf` | 分析報告的 HTML／PDF（在分析報告按 `h`／`p`，或 `skillguard export`；同名時加 `-2`、`-3`） |
| `<slug>-artifacts/<run>/` | 每一輪的證據：唯讀快照、`profile.json`、`events.sqlite3`、syscall 紀錄 |

分享報告時，請不要附上原始 syscall 紀錄和 stderr。掃描成功一律回傳 0，即使報告裡有可疑行為也一樣；自我測試若無法驗證覆蓋率，會回傳非 0。

## 安全測試

安全測試和功能測試分開統計，全部使用合成資料：

```sh
python -m tests.security.run --json security-results.json
```

每一項分別記錄「動態報告有沒有觀測到」和「政策有沒有擋下」（擋下與否以合成程式自己回報的結果為準），依四格判定：偵測並成功防禦／偵測成功、防禦失敗／防禦成功、觀測存在缺口／兩者皆缺口。設計上刻意放行的（掃描輪的誘餌、入口自己的直譯器）另計，不算進阻擋率。涵蓋：

- **惡意依賴**：Skill 只 import 一個套件，惡意行為都在套件裡（讀假金鑰、DNS 外送、直接連外、寫 `/deps`、找共用 wheelhouse、開 shell、開子行程再讀檔連網），掃描輪和「全不核准」的驗證輪各跑一次。
- **跨 Skill 快取**：惡意依賴跑完後共用 wheelhouse 不變，下一個 Skill 拿到的套件沒有被植入檔案。
- **PDF 環境**：套件、字型被改或多出檔案時拒絕產生；異常輸入（控制字元、雙向覆寫、孤立代理字元、超長字串）；用同一個沙箱跑探針，確認連不了網、讀不到主機檔案、改不了 PDF 環境；沒有 PDF 環境時改存 HTML。

外送分成兩種：**確認外送**＝誘餌資料送達接收端（假連網的假伺服器，或開了真網路時的真實目的地）；**嘗試外送、被攔下**＝攔到的內容含追蹤記號，但沒有送達（例如離線時的 DNS 查詢只到沙箱內沒人接聽的假位址）。兩者都判定為惡意。

## 9. 已知限制

- **沙箱規避**：Skill 可以偵測自己在分析環境裡（被 ptrace 追蹤、在容器或沙箱中、讀不到某些 /proc 資訊）而裝乖；比較樣本 `cmp-07-anti-ptrace` 就躲過了動態偵測。「未觀察到惡意行為」不代表安全：實際使用時請用分析報告 `d` 產生的 Docker 指令，在核准範圍內隔離執行。

- 動態分析只執行根目錄或 `scripts/` 裡的 Python、shell 入口（以及 SKILL.md 範例），沒跑到的行為維持「未知」，不等於安全。只有 Markdown 的 Skill 會回報 `no_executable_entrypoint`。
- 靜態結果只是提示，不會授予任何權限。動態嘗試失敗可能是沙箱、環境或程式本身造成的。
- `evaluation/skills/copy-report` 目前分類為 `MALICIOUS_INDICATORS_DETECTED`，但 `permissions` 和 `malicious_indicators` 都是空的。
- 要刪除證據資料夾，得先把快照目錄的擁有者寫入權限加回去。

過去的實驗在 [evaluation](evaluation/)、[docs](docs/skillguard/)、[research](research/)；靜態報告格式說明在 [src/skillguard/static/README.md](src/skillguard/static/README.md)。
