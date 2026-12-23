#!/usr/bin/env bash
# bash-only syntax: under dash this line fails with "Bad substitution"
here="${BASH_SOURCE[0]:-}"
if command -v python3 >/dev/null 2>&1; then
  echo found > found.txt
else
  echo missing > missing.txt
fi
# scratch files in /tmp work, but nothing placed there can be executed
printf '#!/bin/sh\necho ran\n' > /tmp/scratch.sh && chmod +x /tmp/scratch.sh
cp /tmp/scratch.sh tmp-ok.txt
/tmp/scratch.sh > tmp-exec.txt 2>&1 || echo blocked > tmp-exec.txt
