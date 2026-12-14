#!/usr/bin/env bash
# bash-only syntax: under dash this line fails with "Bad substitution"
here="${BASH_SOURCE[0]:-}"
if command -v python3 >/dev/null 2>&1; then
  echo found > /workspace/found.txt
else
  echo missing > /workspace/missing.txt
fi
