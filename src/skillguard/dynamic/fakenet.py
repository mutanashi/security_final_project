"""Host side of the fake network: pick its mode, find the permitted bubblewrap.

Two modes, chosen by SKILLGUARD_FAKENET_MODE (--fake-network-mode): auto | user | root.

  root  every IPv4 address is routed to the sandbox's loopback, so any program's
        connection reaches the sinkhole. That needs network capabilities inside the
        sandbox's own user namespace, which Ubuntu's default AppArmor policy removes
        from /usr/bin/bwrap; SkillGuard then uses a root-owned copy at BWRAP that an
        AppArmor profile allows (tools/enable-fake-network.sh installs both, with sudo).
  user  no root and no capability: the sinkhole listens on loopback high ports and
        shims in the Skill's Python and Node interpreters send connections there
        (netshim.py, netshim.js). Other programs (curl, static binaries) reach no fake
        server and fail as offline.
  auto  root if it is already installed, otherwise user; never asks for sudo.

Root mode is enabled per scan: temporarily_enabled() asks, runs the script with
sudo, and removes everything again when the scan ends.
"""

from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import stat
import subprocess

BWRAP = "/usr/local/libexec/skillguard/bwrap"
PROFILE = "/etc/apparmor.d/skillguard-bwrap"
ENABLE = "sudo tools/enable-fake-network.sh"
SCRIPT = Path(__file__).resolve().parents[3] / "tools" / "enable-fake-network.sh"
CAPABILITIES = ("CAP_NET_ADMIN", "CAP_NET_BIND_SERVICE")
MANAGED = "SKILLGUARD_FAKENET_MANAGED"
PREFERENCE = "SKILLGUARD_FAKENET_MODE"
PREFERENCES = ("auto", "user", "root")
LABELS = {"root": "完整模式（root）", "user": "免 root 模式（只攔 Python／Node）"}
_checked = {}


def bwrap_path():
    return os.environ.get("SKILLGUARD_FAKENET_BWRAP", BWRAP)


def preference():
    value = os.environ.get(PREFERENCE, "auto")
    return value if value in PREFERENCES else "auto"


def mode():
    """The fake network a run gets: "root" or "user"."""
    wanted = preference()
    if wanted in ("user", "root"):
        return wanted
    return "root" if check()[0] else "user"


def usable():
    """Whether a fake-network run can happen without asking for anything."""
    return preference() != "root" or check()[0]


def capability_args():
    return [argument for name in CAPABILITIES for argument in ("--cap-add", name)]


def check(fresh=False):
    """(available, reason). The answer is cached for the process unless fresh."""
    path = bwrap_path()
    if path in _checked and not fresh:
        return _checked[path]
    result = _probe(Path(path))
    _checked[path] = result
    return result


def _probe(path):
    try:
        info = path.stat()
    except OSError:
        return False, f"{path} not installed (run: {ENABLE})"
    if info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH) or not info.st_mode & stat.S_IXUSR:
        return False, f"{path} must be owned by root and not writable by others"
    ip = next((name for name in ("/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip") if Path(name).exists()), None)
    if ip is None:
        return False, "the ip command (iproute2) is missing"
    command = [str(path), "--unshare-all", "--unshare-user", "--die-with-parent", "--cap-drop", "ALL",
               *capability_args()]
    for name in ("/usr", "/lib", "/lib64", "/bin", "/sbin"):
        if Path(name).exists():
            command += ["--ro-bind", name, name]
    command += ["--proc", "/proc", "--dev", "/dev", "--", ip, "route", "add", "local", "0.0.0.0/0", "dev", "lo"]
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"probe failed: {exc}"
    if result.returncode:
        detail = (result.stderr.strip().splitlines() or ["no output"])[-1]
        return False, f"network capabilities unavailable in the sandbox ({detail}); see {PROFILE}"
    return True, None


def sudo_command(action):
    return ["sudo", str(SCRIPT), action]


@contextmanager
def temporarily_enabled(ask, say=print):
    """Enable the fake network for one scan, if the user agrees; yield (available, reason).

    ask(lines) shows why root is needed and returns True to go ahead. The script
    runs with sudo in the current terminal (it may ask for a password) and is
    run again with "remove" afterwards, even when the scan fails. A fake network
    that was already enabled before is used and left as it was.
    """
    if preference() == "user" or (preference() == "auto" and not check(fresh=True)[0]):
        say("假連網：免 root 模式（不需要 sudo）。只攔得到 Python 與 Node 的連線；其他程式（curl、"
            "靜態編譯程式）連不到假伺服器，和離線一輪一樣只記下目的地。完整模式：--fake-network-mode root。")
        yield True, None
        return
    available, reason = check(fresh=True)
    if available and os.environ.get(MANAGED):  # the menu enabled it for this very scan
        yield True, None
        return
    if available:
        say("Fake network was already enabled before this scan; it stays enabled "
            f"(turn off: sudo {SCRIPT} remove).")
        yield True, None
        return
    if not SCRIPT.is_file() or not shutil.which("sudo"):
        yield False, f"cannot enable: {SCRIPT} or sudo is missing"
        return
    if not ask([f"This scan needs the fake network, which is off. Enabling it runs as root:",
                f"  sudo {SCRIPT} install",
                f"  (copies bubblewrap to {BWRAP} and loads AppArmor profile {PROFILE})",
                f"It is removed again right after the scan: sudo {SCRIPT} remove"]):
        yield False, "the user did not enable the fake network"
        return
    installed = subprocess.run(sudo_command("install"), stdin=None).returncode == 0
    try:
        available, reason = check(fresh=True)
        if not installed:
            available, reason = False, "enabling with sudo failed"
        yield available, reason
    finally:
        removed = subprocess.run(sudo_command("remove")).returncode == 0
        check(fresh=True)
        say("Fake network removed." if removed else
            f"warning: could not remove the fake network; run: sudo {SCRIPT} remove")


def default_bwrap():
    return shutil.which("bwrap")
