#!/bin/bash
set -eu -o pipefail
destination=evaluation/results/six-hour-context
deadline=$(( $(date +%s) + 21600 ))
printf 'start_utc=%s\ndeadline_utc=%s\n' "$(date -u +%FT%TZ)" "$(date -u -d "@$deadline" +%FT%TZ)" > "$destination/run.log"
for ((index=0; ; index++)); do
    seed=$((892001 + index / 2))
    budget=$((8 + 8 * (index % 2)))
    base="$destination/seed-${seed}-budget-${budget}"
    remaining=$((deadline - $(date +%s)))
    if ((remaining <= 0)); then break; fi
    printf '%s start seed=%s budget=%s\n' "$(date -u +%FT%TZ)" "$seed" "$budget" >> "$destination/run.log"
    if timeout "$remaining" bash -e -o pipefail -c '
        python3 -B -W error evaluation/context_sprint.py --extended --coverage-study --mixed --seed "$1" --cases 1200 --budget "$2" --output "$3.pending.jsonl" > "$3.summary.pending.jsonl"
        gzip -n -c "$3.pending.jsonl" > "$3.pending.jsonl.gz"
        python3 -B -W error evaluation/context_statistics.py "$3.pending.jsonl.gz" > "$3.statistics.pending.json"
        mv "$3.pending.jsonl.gz" "$3.jsonl.gz"
        mv "$3.summary.pending.jsonl" "$3.summary.jsonl"
        mv "$3.statistics.pending.json" "$3.statistics.json"
        unlink "$3.pending.jsonl"
        sha256sum "$3.jsonl.gz" "$3.summary.jsonl" "$3.statistics.json" >> "$4/SHA256SUMS"
    ' skillguard-cohort "$seed" "$budget" "$base" "$destination" >> "$destination/run.log" 2>&1; then
        printf '%s complete seed=%s budget=%s\n' "$(date -u +%FT%TZ)" "$seed" "$budget" >> "$destination/run.log"
    else
        status=$?
        printf '%s stopped seed=%s budget=%s exit=%s\n' "$(date -u +%FT%TZ)" "$seed" "$budget" "$status" >> "$destination/run.log"
        if ((status == 124)); then break; fi
        exit "$status"
    fi
done
printf 'end_utc=%s\n' "$(date -u +%FT%TZ)" >> "$destination/run.log"
