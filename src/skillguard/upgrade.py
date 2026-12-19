"""Update SkillGuard from its git upstream: fetch, show what is new, ask, then
fast-forward only. Local work is never overwritten; nothing goes online unless
the user asks for this check."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REINSTALL = ("pyproject.toml",)        # changes that need the editable install refreshed
HOST_CHECKS = ("bootstrap.sh",)        # changes that may add host requirements


class UpgradeError(Exception):
    pass


def git(*args, root=ROOT, check=True):
    result = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)
    if check and result.returncode != 0:
        raise UpgradeError(f"git {' '.join(args)} 失敗：{(result.stderr or result.stdout).strip()}")
    return result.stdout.strip()


def status(root=ROOT, fetch=True):
    """What an upgrade would do. Raises UpgradeError when it cannot be done safely."""
    if not (root / ".git").exists():
        raise UpgradeError(f"{root} 不是 git clone，無法自動更新；請重新下載新版。")
    branch = git("rev-parse", "--abbrev-ref", "HEAD", root=root)
    upstream = git("rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}", root=root, check=False)
    if not upstream or branch == "HEAD":
        raise UpgradeError(f"目前分支 {branch} 沒有追蹤遠端分支，不知道要從哪裡更新。")
    if fetch:
        # Interactive: an SSH passphrase prompt goes to the user's terminal.
        code = subprocess.run(["git", "-C", str(root), "fetch", "--quiet"]).returncode
        if code != 0:
            raise UpgradeError("git fetch 失敗（網路或權限問題），沒有任何改變。")
    ahead, behind = (int(n) for n in git("rev-list", "--left-right", "--count", "HEAD...@{u}", root=root).split())
    dirty = git("status", "--porcelain", "--untracked-files=no", root=root).splitlines()
    commits = git("log", "--format=%h %ad %s", "--date=short", "HEAD..@{u}", root=root).splitlines() if behind else []
    files = git("diff", "--name-only", "HEAD", "@{u}", root=root).splitlines() if behind else []
    return {"branch": branch, "upstream": upstream, "ahead": ahead, "behind": behind, "dirty": dirty,
            "commits": commits, "reinstall": any(f in REINSTALL for f in files),
            "host_checks": any(f in HOST_CHECKS for f in files)}


def describe(info):
    """Lines for the user, and whether the update can go ahead."""
    lines = [f"分支：{info['branch']}（追蹤 {info['upstream']}）"]
    if not info["behind"]:
        lines.append("已經是最新版本。" + (f"（本機另有 {info['ahead']} 個還沒推上去的 commit）" if info["ahead"] else ""))
        return lines, False
    lines.append(f"有 {info['behind']} 個新的 commit：")
    lines += [f"  {line}" for line in info["commits"][:20]]
    if len(info["commits"]) > 20:
        lines.append(f"  …另有 {len(info['commits']) - 20} 個")
    if info["ahead"]:
        lines += ["", f"本機有 {info['ahead']} 個遠端沒有的 commit，兩邊已分岔。",
                  "為了不覆蓋你的修改，不會自動更新；請自己 git pull 或 rebase 後處理衝突。"]
        return lines, False
    if info["dirty"]:
        lines += ["", "有尚未 commit 的修改，為了不覆蓋它們，不會自動更新："]
        lines += [f"  {line}" for line in info["dirty"][:10]]
        lines.append("先 commit 或 git stash，再更新一次。")
        return lines, False
    if info["reinstall"]:
        lines.append("pyproject.toml 有變更：更新後會重新安裝 .venv 裡的 SkillGuard。")
    if info["host_checks"]:
        lines.append("bootstrap.sh 有變更：更新後建議再跑一次 ./bootstrap.sh，檢查主機需求。")
    return lines, True


def apply(info, root=ROOT):
    git("merge", "--ff-only", "@{u}", root=root)
    notes = [f"已更新到 {git('log', '-1', '--format=%h %s', root=root)}"]
    if info["reinstall"]:
        venv = root / ".venv" / "bin" / "python"
        if venv.exists():
            code = subprocess.run([str(venv), "-m", "pip", "install", "--quiet", "-e", str(root)]).returncode
            notes.append("已重新安裝 .venv。" if code == 0 else
                         "重新安裝 .venv 失敗，請執行 ./bootstrap.sh。")
        else:
            notes.append("沒有 .venv（用 PYTHONPATH=src 執行），不需重新安裝。")
    if info["host_checks"]:
        notes.append("bootstrap.sh 有變更，建議執行：./bootstrap.sh")
    return notes


def run(check_only=False, assume_yes=False, ask=input, out=print):
    """Returns 0 when up to date or updated, 1 when an update is waiting or blocked, 2 on error."""
    try:
        out("正在連線到 git 遠端檢查新版本…")
        info = status()
        lines, possible = describe(info)
        for line in lines:
            out(line)
        if not possible:
            return 0 if not info["behind"] else 1
        if check_only:
            out("執行 skillguard upgrade 進行更新。")
            return 1
        if not assume_yes:
            try:
                if ask("要更新嗎？ [y/N] ").strip().lower() not in ("y", "yes"):
                    out("沒有更新。")
                    return 1
            except EOFError:
                return 1
        for line in apply(info):
            out(line)
        return 0
    except UpgradeError as exc:
        out(str(exc))
        return 2


if __name__ == "__main__":
    sys.exit(run())
