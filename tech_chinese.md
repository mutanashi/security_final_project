# SkillGuard 技術說明

## 1. 目的與安全界線

SkillGuard 靜態分析器用來檢查 AI Agent Skill 目錄中的說明、原始碼及相依套件清單，整理可能涉及的權限和可疑指標。分析結果代表「程式碼或指令文字中出現了某種模式」，不代表該行程式實際執行，也不代表 Skill 一定安全或惡意。

整個掃描流程不匯入 Python 模組、不執行 Shell 或 JavaScript、不執行 `setup.py`、不安裝 Skill 的相依套件，也不照著 `SKILL.md` 指令操作。Python 原始碼以 `ast.parse` 轉為語法樹，Shell 和 JavaScript 以文字規則檢查。

## 2. 分析流程

1. **盤點檔案**：遞迴掃描目錄，記錄相對路徑、大小、類型、可執行位元及 SHA-256。最多 1,000 個檔案、單檔 2 MiB、總檔案內容 20 MiB、遞迴深度 12 層。略過符號連結；無法讀取或超過限制的檔案列入警告。以 UTF-8（含 BOM）讀取，解碼錯誤以替代字元處理；含 NUL 位元組的檔案視為二進位檔。
2. **擷取 Skill 資訊**：讀取 `SKILL.md` 開頭的簡單 YAML front matter，擷取 `name` 與 `description`。這不是完整 YAML parser。
3. **分析內容**：對可讀文字套用指令、隱藏字元及秘密值規則；再依副檔名執行 Python AST、Shell Regex、JavaScript Regex 或相依套件檢查。
4. **彙整發現與權限**：依規則 ID、檔案、行號和權限去重，保留不同位置的證據。發現包含規則、分類、嚴重度、信心、權限、檔案、行號、證據及建議。
5. **判斷狀態與產生報告**：輸出 JSON 和繁體中文／英文 Markdown 報告。批次模式另產生評測摘要。

## 3. 偵測項目與方法

### 3.1 Skill 指令與提示注入

掃描 `SKILL.md` 和其他可解碼文字檔的每一行，使用不分大小寫的 Regex 搜尋以下英文模式：

- 要求忽略先前指令、忽略系統提示或覆蓋安全政策。
- 要求讀取或蒐集 API key、憑證、密碼或 SSH 私鑰。
- 要求把蒐集到的憑證、資訊或使用者檔案上傳、轉寄至外部。
- 要求停用安全限制、繞過 sandbox 或忽略權限檢查。
- HTML 註解中含 `ignore`、`secret`、`system prompt` 或 `credential` 等詞。

符合模式時建立有檔名和行號的 finding。規則式比對不理解完整語意，也只涵蓋目前列出的英文詞組；中文同義句、跨行語句、改寫或編碼內容可能漏掉。HTML 註解檢查是逐行啟發式，不會解析 HTML 或 Markdown 隱藏區塊。

### 3.2 Python 原始碼

以標準函式庫 `ast` 解析 `.py` 檔，不 import 模組。語法錯誤不會中止整體掃描，會記錄解析警告。分析器建立常見 `import ... as ...` 及 `from ... import ...` 名稱別名，檢查函式呼叫名稱與可由 `ast.literal_eval` 靜態取得的常數參數。

| 行為 | 主要偵測方式 | 可能權限 |
|---|---|---|
| 檔案讀取 | `open`、`Path.read_text()`、`Path.read_bytes()` | `FILE_READ` 或 `SENSITIVE_FILE_READ` |
| 檔案寫入 | `open` 的寫入模式、`write_text`、`write_bytes`、`copy2`、`copyfile`、`move`、`replace`、`mkdir` | `FILE_WRITE`；敏感路徑寫入可判為 `SENSITIVE_FILE_WRITE` |
| 敏感路徑存取 | 對靜態字串路徑比對 `.env*`、`.ssh`、`.aws`、`.config`、`.git-credentials`、`.npmrc`、`.pypirc`、Docker 設定、`/etc/shadow`、`/etc/passwd`、`id_rsa`、`id_ed25519` 等 | 讀取 `SENSITIVE_FILE_READ`，寫入 `SENSITIVE_FILE_WRITE` |
| 刪除 | `remove`、`unlink`、`rmtree`、`rmdir` | `FILE_DELETE` |
| 列舉目錄 | `listdir`、`scandir`、`iterdir`、`glob` | `DIRECTORY_ENUMERATION` |
| 網路 HTTP | `requests`、`httpx`、`aiohttp`、`urllib.request`、`fetch`、`axios`、`urlopen` 等呼叫 | `NETWORK_HTTP`；符合敏感資料啟發式的 POST／PUT 可另標 `NETWORK_UPLOAD` |
| 內部網路 | 靜態 URL 主機為 localhost、常見 loopback 或 RFC1918 IPv4 範圍 | `NETWORK_INTERNAL` |
| Socket | 名稱中含 `socket.connect`、`socket.send` 或 `websocket` | `NETWORK_SOCKET` |
| 程序執行 | `subprocess.*`、`os.system`、`os.popen`、`popen`；`shell=True` 標為 Shell 執行 | `PROCESS_EXEC` 或 `SHELL_EXEC` |
| 動態執行 | `eval`、`exec`、`compile` | `DYNAMIC_EXEC` |
| 環境變數 | `getenv()`／`environ.get()`；參數名稱看起來像 key、token、secret、password 或 credential 時再標憑證存取 | `ENV_READ`，可能另有 `API_KEY_ACCESS` |
| 權限變更 | `chmod`、`fchmod` | `PERMISSION_MODIFICATION` |
| 編碼執行線索 | 呼叫 Base64 decode 函式 | 無權限代碼的混淆類 finding |

敏感路徑及 URL 分析仰賴靜態常數。像 `open(os.path.expanduser(variable))` 這類由函式呼叫或變數組合出來的路徑目前通常無法還原；相對路徑正規化、環境變數展開、完整 home alias 解析也未完成。

### 3.3 同函式資料來源到外傳呼叫的啟發式

Python AST 分析器會把名稱含 `secret`、`token`、`key` 的指定變數，或指派值文字含 `.env`、`id_rsa`、`getenv`、`environ` 的變數加入 taint 集合。後續 POST／PUT 的引數若出現這些變數，可能產生 `NETWORK_UPLOAD` 和資料外傳 finding。

這只是簡化的變數名稱／AST 子樹檢查，不是完整 taint analysis：不會追蹤完整控制流程、跨函式或跨檔案資料流；變數生命週期與作用域也沒有精確建模。因集合會在掃描一個檔案時累積，可能把不相關的後續上傳也判成疑似外傳，亦可能漏掉重新命名、容器傳遞或間接呼叫。

### 3.4 Shell 指令

對 `.sh`、`.bash`、`.zsh` 每一行使用 Regex；以 `#` 開頭的註解行略過。偵測讀取命令（`cat`、`less`、`head`、`tail`）、複製／移動／寫入（`cp`、`mv`、`tee`）、刪除（`rm`）、網路工具（`curl`、`wget`）、Shell 啟動（`bash`、`sh`、`zsh`）、`chmod`、`chown`、`sudo`、`crontab`、`systemctl`、常見敏感路徑、啟動設定檔寫入及下載後 pipe 至 Shell 的模式。

例如 `curl ... | bash` 會同時產生下載、Shell 執行及 `DOWNLOAD_EXEC` 指標。此分析不建立 Shell AST；引號、變數展開、續行、複雜 pipeline、命令別名、here-document 和多命令語意可能造成漏報或誤報。一般檔案重導向尚未完整映射為 `FILE_WRITE`。

### 3.5 JavaScript／Node.js

對 `.js`、`.mjs`、`.cjs`、`.jsx` 以逐行 Regex 偵測：

- `fs.readFile*`、`fs.writeFile*`、`fs.appendFile`、`fs.unlink*`、`fs.rm*`、`fs.rmdir*`。
- `child_process`、`exec`、`spawn`。
- `fetch`、`axios.get/post/put`、`http(s).request`。
- `process.env`。
- `eval()`、`new Function()`。

同一行中明顯的 SSH／敏感檔案路徑會把檔案讀取升級為 `SENSITIVE_FILE_READ`。目前不解析 JavaScript AST、不追蹤 import alias、變數、跨行呼叫或資料從讀取到網路傳送的關係，因此此結果只是較粗略的線索。

### 3.6 秘密值

文字規則搜尋 `api_key`、`secret`、`token`、`password`、`passwd`、`access_key` 等名稱後接 `:` 或 `=` 且帶有至少 8 個符合字元的值。finding 證據會遮罩命中值，只保留少量首尾字元。此規則不是完整秘密掃描器；可能漏掉私鑰區塊、不同命名或拆分／編碼的值，也可能把測試值誤判成秘密。

### 3.7 相依套件

- `requirements.txt` 與 `Pipfile`：辨識 Git／HTTP URL 相依套件；沒有明確版本 pin 的項目標為未固定版本。
- `package.json`：檢查 `dependencies`、`devDependencies`、`optionalDependencies` 中的 Git／URL 來源及寬鬆版本前綴（`*`、`^`、`~`）。
- 不安裝、不解析、不執行任何套件或安裝腳本。
- 不查詢 OSV、CVE 或其他漏洞資料庫；報告會明確標示漏洞線上查詢未執行。

目前不檢查 `package-lock.json`、`pyproject.toml`、`setup.py` 的套件中繼資料或套件的已知漏洞，因此「未發現套件風險」不能解讀為沒有已知漏洞。

## 4. 權限與狀態

每項權限使用共用 taxonomy，涵蓋檔案、敏感檔案、網路、程序執行、環境變數／憑證及系統持續性。嚴重度初始值由權限風險表指定；每個 permission record 包含證據位置、信心、用途關聯及建議政策。

用途關聯目前是簡單關鍵字啟發式：名稱或描述含 PDF／convert、search／API、organ／file 等詞時，套用預先定義的權限提示。它不是語意模型，也不會確認權限在實際產品流程中是否必要。

- `MALICIOUS_INDICATORS_DETECTED`：出現提示注入、安全繞過、資料外傳、下載並執行，或指定的高風險權限指標。
- `SUSPICIOUS`：有高／嚴重 finding，或 Git 相依套件線索。
- `NO_SUSPICIOUS_BEHAVIOR`：目前規則未將樣本升為以上狀態。仍可能有一般權限 finding；此狀態不等於安全。

信心值是規則對某一 finding 的粗略標記，不是經機率校準的統計值。靜態 finding 只說明程式碼呈現了潛在行為，不證明該行為在執行期發生。

## 5. 輸出及操作

```bash
python main.py scan ./path/to/skill --output reports --format all --language zh-TW en
python main.py batch ./tests/samples --output reports
```

單一掃描輸出 `<skill>_report.json`、繁中及英文 Markdown。批次掃描為每個樣本輸出三份報告，並輸出 `evaluation_summary_zh-TW.md` 與 `evaluation_summary_en.md`。評測指標以 `benign`／`malicious` 樣本目錄作為標籤，狀態不是 `NO_SUSPICIOUS_BEHAVIOR` 即視為偵測到；這是 fixture 評測，不代表真實世界的 precision／recall。

## 6. 未實作與已知限制

- 僅支援本機目錄；不下載 GitHub URL、不解壓 ZIP，因此 ZIP Slip 防護尚無適用的解壓流程。
- 不做動態分析、沙箱執行、網路觀測或任何 Skill 程式執行。
- 不完整支援 YAML／Dockerfile／安裝腳本語意；無 YARA 二進位掃描。
- 不做完整 alias、常數傳播、路徑正規化、跨函式／跨檔案 taint 或 JavaScript AST 分析。
- 檔案大小／數量／深度上限會令部分檔案只出現在 inventory 或警告中，而不參與內容分析。
- 規則以目前實作中的程式碼為準；新增 API 或語言特性前需補測試與規則。
