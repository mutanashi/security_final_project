#!/usr/bin/env bash
# Local offline demonstration. Requires the prepared Linux 6.8 QEMU bundle.
set -euo pipefail
cd "$(dirname "$0")/.."
export SKILLGUARD_DEMO_VM="${SKILLGUARD_DEMO_VM:-$HOME/sg-report-vm-1217}"
if [[ ! -x "$SKILLGUARD_DEMO_VM/root/usr/bin/qemu-system-x86_64" ]]; then
  echo "找不到已準備的離線 VM，未啟動。" >&2
  exit 1
fi
export PYTHONPATH="$PWD/src"
export TERM="${TERM:-xterm-256color}"
export LC_ALL=C.UTF-8
SKILLGUARD_HOME=$(mktemp -d "$HOME/sg-tui-demo-XXXXXXXX")
export SKILLGUARD_HOME
mkdir "$SKILLGUARD_HOME/input"
for name in benign demo-config unit-converter; do
  cp -R "tests/fixtures/skills/$name" "$SKILLGUARD_HOME/input/"
done
echo "本次工作目錄 $SKILLGUARD_HOME"
/usr/bin/python3 -B -m skillguard menu
echo "本次報表 $SKILLGUARD_HOME/output"
