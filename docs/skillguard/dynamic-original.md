# Dynamic Capability Profiling for Agent Skills

The research sprint records [source comparisons](research/RELATED_WORK.md), [experimental results](research/EXPERIMENT_RESULTS.md), [negative results](research/NEGATIVE_RESULTS.md), and the [current assessment](research/FINAL_ASSESSMENT.md). Pinned revisions and resource settings are in [experiment_config.json](research/experiment_config.json).

The latest study compares [higher-order discovery and policy validation](research/PROFILING_FOLLOWUP.md). Analysis integrity, sandboxing, and enforcement support the profiling workflow.

## Dynamic Analysis handoff

```sh
PYTHONPATH=src python3 -m skillguard.dynamic --mode baseline --output /tmp/skillguard-baseline
PYTHONPATH=src python3 -m skillguard.dynamic --mode custom --coverage-order 3 --budget 16 --output /tmp/skillguard-custom
```

The dynamic entry point profiles the bundled functional report fixture using an external syscall observer and writes a versioned JSON profile, indexed SQLite event store and original traces. Linux with Landlock ABI 4+ and an environment that permits strace on its own worker are required. The output contains observations for the permission team. The earlier combined CLI is a historical experiment and remains reproducible through `python -m skillguard.dynamic.cli`. [Team interface and evidence format](07-dynamic-handoff.md)

## SkillGuard 動態檔案與 TCP 防禦實驗

在支援 Landlock ABI 4 以上且可建立本機 TCP socket 的 Linux x86_64 或 aarch64 執行：

```sh
python3 src/skillguard/dynamic/runtime.py
```

CLI 使用臨時目錄、合成資料和兩個僅監聽 `127.0.0.1` 的 TCP 端點，依序執行基線與政策強制測試。每筆讀寫與連線事件即時輸出為 JSON Lines，包含目標、核准狀態及實際結果。父程序比對報表內容、受限目錄快照及兩個監聽端的收件結果，驗證失敗時回傳非零狀態。

實驗使用固定測試程式。事件由測試程式與監聽端記錄，存取拒絕由 Linux 核心執行。Landlock 網路規則依 TCP 目的連接埠授權。實驗範圍為檔案讀寫和 TCP 連線，無需 root，也不會調整主機防火牆或系統服務。

同一指令也會輸出 CPU 時間、尖峰 RSS 和三項單程序資源上限的驗證結果。實驗流程與量測邊界見 [架構文件](docs/skillguard/02-architecture.md)。

## 重跑 Benchmark

```sh
python3 evaluation/benchmark.py --runs 60 --output /tmp/skillguard-benchmark.jsonl
```

每輪重放固定的合成工具操作，並核對基線、強制政策、資源上限與取樣結果。輸出檔須使用新路徑，會保存每輪原始事件、判定與整體統計。
