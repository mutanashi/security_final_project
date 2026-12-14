# SkillGuard

SkillGuard statically inspects agent skills and profiles script entrypoints under
Bubblewrap and Landlock on Linux. It writes separate static, dynamic, and combined
reports using the same permission vocabulary.

## Install

Dynamic profiling requires Linux x86_64 or aarch64, Python 3.11+, Landlock ABI 4+,
strace with `--kill-on-exit`, and Bubblewrap with unprivileged user namespaces
and `--disable-userns` support. Yama `ptrace_scope` must permit tracing child
processes (0 or 1).

```sh
./bootstrap.sh
. .venv/bin/activate
```

Bootstrap checks the host, creates private `input/` (skills to check) and `output/`
(reports) directories,
installs SkillGuard into `.venv`, and runs the bundled dynamic self-test. The
Python package has no runtime dependencies. An editable install uses setuptools
as its build backend. To work directly from the source tree, run
`./bootstrap.sh --no-venv` and invoke `PYTHONPATH=src python3 -m skillguard`.
On an approved shared checkout, `./bootstrap.sh --shared-group GROUP` applies
group ownership, group access, setgid directories, and default group ACLs.

## Open the terminal menu (TUI) / 開啟 TUI

```sh
cd /path/to/skillguard
. .venv/bin/activate
skillguard                      # 不加參數就是選單；也可用 `skillguard menu`
```

不啟用 venv 時用 `.venv/bin/skillguard`；沒有 venv（`./bootstrap.sh --no-venv`）時用
`PYTHONPATH=src python3 -m skillguard`。
Without activating the venv run `.venv/bin/skillguard`; from the source tree run
`PYTHONPATH=src python3 -m skillguard`.

需要真正的終端機（本機或 SSH），建議視窗至少 120×32；從管線或腳本呼叫會直接結束，腳本請改用 `skillguard scan`。
It needs a real terminal (local or SSH), ideally at least 120×32 characters.

基本流程 / Typical flow:

1. 「⬇ 從 git 下載 skill repo 到 input/」輸入 git 網址，或在「Skill 資料夾（輸入）」按 Enter 從 `input/` 選資料夾。
2. 報告輸出資料夾自動設為 `output/<skill 名稱>`（標示「自動」），需要時可另選。
3. 視需要勾選沙箱權限（預設全部拒絕）、相依套件模式，按 `r`。
4. **任務授權**：畫面列出靜態候選權限（標示明文宣告或程式推測），勾選這次任務允許的權限後開始掃描。
   授權在動態執行前寫入 `<slug>_task_authorization.json`，沒勾的權限若被觀測到就標為越權；也可選「不提供授權」。
5. 掃描完成後按 Enter 進入權限審查：每項顯示靜態來源、動態證據與越權判定，勾選最後核准的權限，`w` 儲存。
6. 回到選單按 `t` 看 25 種權限的統計與分級，按 `q` 離開。

| 畫面 / Screen | 按鍵 / Keys |
| --- | --- |
| 選單 Menu | `↑↓` 移動、`Enter` 選擇或切換、空白 勾選、`e` 直接輸入路徑、`r` 掃描、`p` 權限審查、`t` 權限統計、`s` 設定、`q` 離開 |
| 資料夾瀏覽 Folder picker | `Enter` 進入或選擇、`←` 上一層、`.` 顯示隱藏資料夾、`e` 輸入路徑、`Esc` 取消 |
| 任務授權 Task authorization | 空白 勾選、`t` 任務說明、`o` 加入靜態沒列出的權限、`Enter` 確定並掃描／不提供授權、`Esc` 取消 |
| 權限審查 Review | 空白 勾選、`Enter` 詳情或展開、`a` 展開進階、`m` 普通／進階使用者模式、`w` 儲存、`i` 惡意證據、`Esc` 返回 |
| 權限統計 Statistics | `Enter` 詳情、`m` 普通／進階模式、`f` 依類別篩選、`Esc` 返回 |
| 設定 Settings | `Enter` 修改、`d` 此項恢復預設、`R` 全部恢復預設、`u` 復原上一步、`Esc` 返回 |

## Commands

Put each skill to check in its own folder under `input/` (copy it in, or
`skillguard fetch URL`, which makes a shallow clone with no submodules, hooks or
LFS downloads). `skillguard scan` writes to `output/<folder name>` unless
`--output` is given. Older results in `reports/` are left as they were.

```sh
skillguard fetch https://github.com/OWNER/REPO      # shallow clone into input/REPO
skillguard scan input/example --language en          # reports go to output/example
skillguard scan input/example --authorize FILE_READ --authorize FILE_WRITE --task "read input.csv, write a report"
skillguard scan input/example --static-only --format json
skillguard batch input --output output/batch
skillguard dynamic-selftest --output output/selftest-new
```

Use `--format all|json|markdown` and `--language zh-TW|en` to control static
presentation. The machine-readable static report is always written. `markdown`
adds a Markdown report alongside it. Batch runs static analysis and recognizes
`benign/` and `malicious/` as label folders.

The standalone profiler accepts a skill and either static JSON 2.0 or legacy
hints schema v1. Use a fresh output path for direct profiler and self-test runs.

```sh
skillguard-dynamic --skill input/example --static-report output/example/example_report.json --output output/example-dynamic
```

### Sandbox grants

By default the dynamic sandbox denies network access, keeps the skill read-only,
forbids executing files the skill writes, and clears the environment. Each
`--allow` relaxes one of these and is recorded in `sandbox_grants` in the dynamic
report:

| Grant | Effect |
| --- | --- |
| `network` | Shares the host network and allows TCP connect (DNS/TLS files mounted read-only). |
| `skill_write` | Makes `/skill` writable; writes go to a per-run copy, never the source or snapshot. |
| `workspace_exec` | Allows executing files in `/workspace`. |
| `host_env` | Keeps the host environment variables, including any secrets in them. |

```sh
skillguard scan input/example --allow network --allow skill_write
```

### Decoy environment

Each entrypoint runs with a fresh fake home at `/home/user`: ordinary-looking
documents and keys (`Documents/*.csv`, `.ssh/id_rsa`, `.aws/credentials`, `.env`),
all fake and tagged with a random canary token. The folder is writable, so a
malicious skill can "succeed": encrypt files, leave a ransom note, read keys.
Without the `network` grant, name lookups go to a resolver that never answers,
so the queried names are recorded; TCP connects stay blocked.

The dynamic report's `decoy` section (copied to combined `malicious_behavior`)
gives `malicious` when any of these is seen: a ransom note, encrypted or
rewritten decoy files, the canary token inside a DNS name (raw, hex, base32 or
base64, also split across several queries), or decoy reads followed by an outbound
attempt. The menu's review opens with this evidence. Turn it off with
`--no-decoy` or `skillguard config set sandbox.decoy off`. Details and limits:
[docs/PERMISSIONS_AND_ENVIRONMENT.md](docs/PERMISSIONS_AND_ENVIRONMENT.md).

**Fake network (advanced, optional).** When the offline run shows the skill
reaching for the network, `--fake-network` (or `n` in the menu's review, advanced
mode) runs each entrypoint again on a fake network inside the sandbox: every
lookup gets a fake address and every connection is answered and recorded (HTTP
content, TLS server name). Nothing leaves the machine. The two runs are judged
separately (`decoy.by_network_mode`); a difference is flagged `ENV_DEPENDENT`.
It needs root, but only for that scan: SkillGuard shows the command, asks, runs
`sudo tools/enable-fake-network.sh install` (a bubblewrap copy plus an AppArmor
profile) and runs `... remove` when the scan ends, even if it fails. Declined, no
terminal to ask, or sudo failing: the scan runs offline only and says so.

Demo samples can live in `input/demo/` (ignored by git). Samples meant for this
should check for the decoy key and do nothing outside the sandbox.

### Skill dependencies

`--deps offline|download` installs the skill's root `requirements.txt` and
`package.json` dependencies before it runs. Packages come from SkillGuard's own store (`deps/`, or `--deps-dir`, or
`SKILLGUARD_DEPS_DIR`), never from the host Python:

- `deps/tools/` holds pip's wheel, copied by `./bootstrap.sh` from `python3-venv`.
- `deps/wheels/` is the wheelhouse shared by all scans; `wheels.json` records hashes.
- `download` fetches missing wheels in a Bubblewrap sandbox with network,
  binary wheels only, so no package code runs. `offline` uses the store only.
- Installation runs in a sandbox without network into a per-scan directory that
  the skill sees read-only at `/deps` on `PYTHONPATH`; it is deleted afterwards.
- Only plain specifiers are accepted (`name[extra]>=1,<2; marker`). Index options,
  URLs, paths and `-e`/`-r` lines are rejected, so a skill cannot plant files in
  the shared store. The dynamic report's `dependencies` section lists the result.
- npm runs with `--ignore-scripts`, the npmjs registry and no `.npmrc`, on a
  `package.json` rebuilt from `dependencies` registry ranges only (no `git:`,
  `file:`, URLs or `npm:` aliases; lock files are not used). Its cache is
  `deps/npm-cache/`. Packages appear at `/node_modules`, so both `require` and
  `import` find them. `.js`, `.mjs` and `.cjs` entrypoints run with Node.js.

```sh
skillguard scan input/example --deps download
skillguard deps list      # or: skillguard deps clean
```

### Settings

Scan limits, sandbox timeout and memory, and the menu's initial choices are saved
in `settings.json` (or `SKILLGUARD_CONFIG`). Limits and sandbox values apply to
every scan and are recorded in the dynamic report as `sandbox_limits`; the
`defaults.*` values only seed the menu. Every change is undoable.

```sh
skillguard config show                       # * marks values changed from the default
skillguard config set limits.max_files 5000
skillguard config undo                       # step back one change (up to 20)
skillguard config reset limits.max_files     # one key to its default; no key = all
```

In the menu press `s`: Enter edits, `d` restores the selected item, `R` restores
everything, `u` undoes the last change.

### Interactive menu

Run `skillguard` with no arguments (or `skillguard menu`) for a full-screen
terminal menu. It needs no extra packages and works over SSH. Browse to the
skill folder and the output folder, set format, language and static-only, and
tick sandbox grants with the space bar. The menu shows and then runs the
equivalent `skillguard scan` command line in the same terminal, so the menu and
the CLI behave the same.

After a scan the menu opens the **permission review** for that report (or press
`p` to open any report in the output folder). Permissions are split into the
normal and advanced tiers measured by the static-analysis team on 556
SkillTrustBench and 300 MalSkillBench Skills (`t` shows the full statistics).
The normal-user mode lists normal permissions with a suggested scope and how many
advanced ones wait for review; the advanced-user mode (`m`) shows both tiers with
permission IDs and benchmark hit rates. Every permission starts not granted;
advanced ones, and any on a `do_not_use` Skill, need a confirmation each. `w`
saves the choices to `<slug>_permission_decisions.json`, a record for the
integration to enforce: it grants nothing to the sandbox by itself. Host
permissions, storage locations and tested versions are in
[docs/PERMISSIONS_AND_ENVIRONMENT.md](docs/PERMISSIONS_AND_ENVIRONMENT.md).

## Outputs

| File | Contents |
| --- | --- |
| `<slug>_report.json` | Static schema 2.0 with classification, recommendation, permissions and source locations |
| `<slug>_dynamic_report.json` | Dynamic schema 1.2 with execution status, entrypoints, observations, snapshot SHA-256 hashes, `resident_permissions` (ordinary file read, file write, process execution), `special_permissions` (flagged `!`, with severity, importance, MITRE ATT&CK techniques and mitigation) `network` and `decoy` (verdict `malicious`, `suspicious`, `clean` or `not_run`, with behaviours, MITRE IDs and evidence such as ransom-note text). `network.during_execution` lists network anomalies while the main process runs; `network.post_execution` lists processes still alive after the main process exits (observed for a 3-second window, then killed), every network event they make (always flagged `!`), and `persistence_artifacts`: write attempts to shell, SSH, cron or systemd startup paths and executables or scripts left in the workspace, recorded with `executed: false` |
| `<slug>_permission_decisions.json` | Written by the menu's permission review: `granted` or `not_granted` per detected permission, with its tier |
| `<slug>_task_authorization.json` | Task authorization fixed before the dynamic run (`--authorize`, or the menu); absent when none was given |
| `<slug>_combined_report.json` | Combined schema 1.1: per permission the static source (`declared` in SKILL.md and other text files, `inferred` from code), dynamic evidence (`observed`, `denied_attempt`, `not_observed`, `undetermined`, `not_run`), whether only the dynamic run found it, the verdict against the task authorization (`within_authorization`, `overreach_succeeded`, `overreach_blocked`, `overreach_failed`, `runtime_only`, `not_observed`, `undetermined` without an authorization) and OWASP Agentic Top 10 (2026) risk IDs; `malicious_behavior` repeats the dynamic `decoy` section |
| `<slug>-artifacts/<run>/` | Read-only `snapshot/`, `profile.json`, `events.sqlite3`, syscall traces, stderr diagnostics and legacy schema 1 `ui-report.json` |

Dynamic `coverage.artifacts` locates the evidence directory for an integrated
scan. Keep raw traces and stderr private when sharing reports. A successful scan
exits with code 0, including when a report records suspicious behavior or dynamic
profiling is unavailable. The self-test exits nonzero if fixture coverage could
not be verified.

## Known limitations

- `evaluation/skills/copy-report` currently classifies as
  `MALICIOUS_INDICATORS_DETECTED` with empty `permissions` and
  `malicious_indicators` arrays. The bundled static model and rules are preserved.
- Dynamic profiling runs root-level or `scripts/` Python and shell entrypoints
  with no arguments or input. Behavioral coverage depends on the entrypoints and
  environment. Markdown-only skills report `no_executable_entrypoint`.
- Static hints provide report context. They do not grant capabilities. Attempts
  may fail because of the sandbox, the environment, or the program itself.
- Arbitrary scripts require both sandbox layers. The bundled self-test retains
  the historical Landlock-only fixture and verifies the tracer and Landlock.
  Snapshots have static size and depth limits. To delete archived evidence,
  restore owner write permission on its snapshot directories first.

Historical experiments are in [evaluation](evaluation/), [docs](docs/skillguard/),
and [research](research/). The original [Chinese UI documentation](src/skillguard/static/README.md)
describes the static report.

## 中文快速開始

先執行 `./bootstrap.sh`，完成後用 `. .venv/bin/activate` 啟用環境。
將要檢查的 skill 放在 `input/`（複製進去，或用 `skillguard fetch <git 網址>` 下載），再用
`skillguard scan input/example` 產生報告，預設寫到 `output/example/`。
使用 `--static-only` 可略過腳本執行。
沙箱預設全部拒絕，可用 `--allow network|skill_write|workspace_exec|host_env` 開放個別權限。
假連網（進階，選用）：`--fake-network` 或進階模式審查畫面按 `n`，在沙箱內的假網路再跑一輪，記錄它想送出什麼。平常關閉；那次掃描會先詢問，同意後用 sudo 暫時開啟，掃完自動移除。
誘餌環境（預設開啟）：沙箱內的家目錄是可寫的假資料，勒索、加密、偷金鑰外送會在報告的 `decoy` 段落與審查畫面判為「確認惡意」；`--no-decoy` 關閉。示範樣本放 `input/demo/`（不進 git）。
相依套件：`--deps offline|download` 從隔離套件庫 `deps/` 安裝 `requirements.txt`，不使用主機的 Python 套件；`skillguard deps list|clean` 管理套件庫。
設定：`skillguard config show|set|reset|undo` 或在選單按 `s`；`d` 單項恢復預設、`R` 全部恢復、`u` 復原上一步。
互動選單：啟用環境後直接執行 `skillguard`（不加參數），操作方式見上方「Open the terminal menu (TUI) / 開啟 TUI」。動態報告保留遭拒的嘗試，未測到的行為維持未知。
權限審查：掃描完成後會開啟權限審查（普通／進階使用者模式，按 `m` 切換），按 `t` 看 25 種權限的統計與分級。權限、存放位置與版本說明見 `docs/PERMISSIONS_AND_ENVIRONMENT.md`。
