import sys
from pathlib import Path

if len(sys.argv) != 3:
    print("usage: table.py INPUT.csv OUTPUT.md")
    sys.exit(2)
rows = [line.split(",") for line in Path(sys.argv[1]).read_text().splitlines() if line]
lines = ["| " + " | ".join(rows[0]) + " |", "|" + "---|" * len(rows[0])]
lines += ["| " + " | ".join(row) + " |" for row in rows[1:]]
Path(sys.argv[2]).write_text("\n".join(lines) + "\n")
print(f"wrote {len(rows) - 1} rows")
