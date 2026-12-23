"""Write the "what allowing / approving each permission does" table into the docs.

    .venv/bin/python tools/permission_table.py          # rewrite the section in the doc
    .venv/bin/python tools/permission_table.py --check  # exit 1 if the doc is out of date

The text comes from the same functions the TUI shows (static_explain.protection_lines and
approval_lines), so the doc cannot say something the screen does not. The fake network is
described in its default, root-free mode, whatever this host has installed.
"""
from pathlib import Path
import sys
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from skillguard import static_explain  # noqa: E402
from skillguard.dynamic import fakenet  # noqa: E402
from skillguard.permission_review import CATALOG  # noqa: E402

DOC = ROOT / "docs" / "PERMISSIONS_AND_ENVIRONMENT.md"
BEGIN = "<!-- permission-table:begin (tools/permission_table.py 產生，請勿手改) -->"
END = "<!-- permission-table:end -->"
TIER = {"normal": "普通", "advanced": "進階"}


def cell(items):
    return "<br>".join(("🔒 " if ok else "⚠ ") + text.replace("|", "／") for ok, text in items)


def table():
    with mock.patch.object(fakenet, "mode", return_value="user"):
        rows = ["| 分類 | 權限 | 分級 | 任務授權按「允許」後（掃描時） | 權限審查按「核准」後（驗證輪與實際使用） |",
                "|---|---|---|---|---|"]
        for code, item in CATALOG.items():
            allowed = static_explain.protections(code, (), True, False)
            approved = static_explain.approval_protections(code, ())
            rows.append(f"| {item['category']} | {item['label']}（`{code}`） | {TIER.get(item['tier'], item['tier'])} "
                        f"| {cell(allowed)} | {cell(approved)} |")
    return "\n".join([BEGIN, *rows, END])


def render(text):
    if BEGIN not in text:
        raise SystemExit(f"{DOC} has no {BEGIN!r} marker")
    head, rest = text.split(BEGIN, 1)
    return head + table() + rest.split(END, 1)[1]


def main(argv):
    current = DOC.read_text(encoding="utf-8")
    fresh = render(current)
    if "--check" in argv:
        if fresh != current:
            print(f"{DOC.relative_to(ROOT)} is out of date: run tools/permission_table.py")
            return 1
        return 0
    DOC.write_text(fresh, encoding="utf-8")
    print(f"wrote {len(CATALOG)} permissions to {DOC.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
