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

## Outputs

| File | Contents |
| --- | --- |
| `<slug>_report.json` | Static schema 2.0 with classification, recommendation, permissions and source locations |
| `<slug>_dynamic_report.json` | Dynamic schema 1.0 with execution status, entrypoints, observations and snapshot SHA-256 hashes |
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
使用 `--static-only` 可略過腳本執行。動態報告保留遭拒的嘗試，未測到的行為維持未知。
