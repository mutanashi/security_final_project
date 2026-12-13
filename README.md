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

Bootstrap checks the host, creates private `skills/` and `reports/` directories,
installs SkillGuard into `.venv`, and runs the bundled dynamic self-test. The
Python package has no runtime dependencies. An editable install uses setuptools
as its build backend. To work directly from the source tree, run
`./bootstrap.sh --no-venv` and invoke `PYTHONPATH=src python3 -m skillguard`.
On an approved shared checkout, `./bootstrap.sh --shared-group GROUP` applies
group ownership, group access, setgid directories, and default group ACLs.

## Commands

```sh
skillguard scan skills/example --output reports/example --language en
skillguard scan skills/example --output reports/example --static-only --format json
skillguard batch skills --output reports/batch
skillguard dynamic-selftest --output reports/selftest-new
```

Use `--format all|json|markdown` and `--language zh-TW|en` to control static
presentation. The machine-readable static report is always written. `markdown`
adds a Markdown report alongside it. Batch runs static analysis and recognizes
`benign/` and `malicious/` as label folders.

The standalone profiler accepts a skill and either static JSON 2.0 or legacy
hints schema v1. Use a fresh output path for direct profiler and self-test runs.

```sh
skillguard-dynamic --skill skills/example --static-report reports/example/example_report.json --output reports/example-dynamic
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
skillguard scan skills/example --output reports/example --allow network --allow skill_write
```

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
skillguard scan skills/example --output reports/example --deps download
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

## Outputs

| File | Contents |
| --- | --- |
| `<slug>_report.json` | Static schema 2.0 with classification, recommendation, permissions and source locations |
| `<slug>_dynamic_report.json` | Dynamic schema 1.2 with execution status, entrypoints, observations, snapshot SHA-256 hashes, `resident_permissions` (ordinary file read, file write, process execution), `special_permissions` (flagged `!`, with severity, importance, MITRE ATT&CK techniques and mitigation) and `network`. `network.during_execution` lists network anomalies while the main process runs; `network.post_execution` lists processes still alive after the main process exits (observed for a 3-second window, then killed), every network event they make (always flagged `!`), and `persistence_artifacts`: write attempts to shell, SSH, cron or systemd startup paths and executables or scripts left in the workspace, recorded with `executed: false` |
| `<slug>_combined_report.json` | Combined schema 1.0 with both report references and per-permission reconciliation |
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
將要檢查的 skill 放在 `skills/`，再用
`skillguard scan skills/example --output reports/example` 產生三份 JSON。
使用 `--static-only` 可略過腳本執行。
沙箱預設全部拒絕，可用 `--allow network|skill_write|workspace_exec|host_env` 開放個別權限。
相依套件：`--deps offline|download` 從隔離套件庫 `deps/` 安裝 `requirements.txt`，不使用主機的 Python 套件；`skillguard deps list|clean` 管理套件庫。
設定：`skillguard config show|set|reset|undo` 或在選單按 `s`；`d` 單項恢復預設、`R` 全部恢復、`u` 復原上一步。
互動選單：直接執行 `skillguard`（不加參數），在終端機內選擇輸入、輸出資料夾，並用空白鍵勾選沙箱權限。動態報告保留遭拒的嘗試，未測到的行為維持未知。
