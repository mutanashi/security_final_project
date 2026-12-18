"""Opt-in, offline QEMU runner for the three bundled demonstration Skills only."""
import base64
import hashlib
import json
import os
import sys
import compileall
from pathlib import Path
import shutil
import subprocess
import tempfile


FIXTURES = {
    "unit-converter": {
        "run.py": "607ce847db9cbcbacbd94215908401f1612f4351a842c5cdb2c7f4b55ae4cf74",
        "SKILL.md": "a0c51d630fef64795e6cb0b48b70eac5fe606e4a89029e6098d1f9c80fc16c86"},
    "benign": {
        "message.txt": "1b43923db111392f3dd19beac7758e980145a01a2fac872d4fe90fbb53fdba1c",
        "SKILL.md": "77520cdf23a3ff3d6a365b098b097e5641e1c2eecff357e35f836d9a38f15b3d",
        "scripts/nested/run.py": "69973db0c1726e6bd09182791494d5963a614257e1ec8e7d9f1213631277aff3"},
    "demo-config": {
        "run.py": "ecfb5be1784f4b708525f04048f22afeb1a0ddbdd7cd2c573a0bf0ea574968aa",
        "SKILL.md": "076b155c076d1f5620f5191600eea259620965a0e49bc599c76e22432a95ff91"},
}

DRIVER = """
import base64, ctypes, json, os, platform
from pathlib import Path
os.setgroups([])
os.setgid(1000)
os.setuid(1000)
from skillguard.dynamic.skill_profile import profile_skill
args = json.loads(Path('request.json').read_text())
abi = ctypes.CDLL(None).syscall(444, 0, 0, 1)
if abi < 4:
    raise RuntimeError("Landlock unavailable")
out = Path('/tmp/run')
profile_skill(Path('sample'), out, args['slug'], args['hints'], limits=args['limits'])
info = dict(kernel=platform.release(), abi=abi, uid=os.getuid(), gid=os.getgid())
print('SG_ENV', json.dumps(info), flush=True)
for path in sorted(out.iterdir()):
    if path.is_file():
        print('SG_FILE', path.name, base64.b64encode(path.read_bytes()).decode(), flush=True)
print('SG_END', flush=True)
"""


def copy_fixture(source, slug, dest):
    if slug not in FIXTURES or source.is_symlink():
        raise ValueError("離線 VM 僅接受三個原版範例")
    expected = FIXTURES[slug]
    if any(p.is_symlink() for p in source.rglob("*")) or {
            p.relative_to(source).as_posix() for p in source.rglob("*") if p.is_file()} != set(expected):
        raise ValueError("範例檔案清單不符")
    for name, digest in expected.items():
        content = (source / name).read_bytes()
        if hashlib.sha256(content).hexdigest() != digest:
            raise ValueError("範例內容已變更，拒絕執行")
        path = dest / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)


def receive(log, run, slug):
    files = {"profile.json", "events.sqlite3", "ui-report.json", "context-001.strace", "context-001.stderr"}
    info = None
    done = False
    for line in log.splitlines():
        if line.startswith(b"SG_ENV "):
            info = json.loads(line[7:])
        elif line.startswith(b"SG_FILE "):
            _, name, raw = line.split(b" ", 2)
            name = name.decode("ascii")
            if name not in files:
                raise ValueError("VM 傳回未預期的檔案")
            files.remove(name)
            (run / name).write_bytes(base64.b64decode(raw, validate=True))
        elif line == b"SG_END":
            done = True
    if not done or files or not info or info["abi"] < 4 or info["uid"] != 1000 or info["gid"] != 1000:
        raise ValueError("VM 缺少完整執行收據")
    profile = json.loads((run / "profile.json").read_bytes())
    hashes = {f["path"]: f["sha256"] for f in profile["snapshot"]["files"]}
    if profile["skill_id"] != slug or hashes != FIXTURES[slug] or profile["runtime"]["sandbox_grants"]:
        raise ValueError("VM 掃描來源不符")
    ctx, = profile["contexts"]
    digest = hashlib.sha256((run / "context-001.strace").read_bytes()).hexdigest()
    if digest != ctx["evidence"]["sha256"] or (ctx["status"] == "Executed" and not ctx["sandbox_entered"]):
        raise ValueError("VM 沙箱證據不符")
    (run / "vm.json").write_text(json.dumps(info))
    return profile


def run_demo(vm, target, run, slug, hints, limits):
    root = vm / "root"
    if not (root / "usr/bin/qemu-system-x86_64").is_file():
        raise ValueError("未找到相容的本機示範 VM")
    run.mkdir(mode=0o700)
    copy_fixture(target, slug, run / "snapshot")
    print("離線示範 VM 正在執行動態檢測，請稍候…", flush=True)
    with tempfile.TemporaryDirectory(dir=vm) as tmp:
        fs = Path(tmp) / "fs"
        shutil.copytree(vm / "fs", fs, symlinks=True,
                        ignore=lambda d, names: {"work", "driver.py"} if Path(d) == vm / "fs" else set())
        # Build only the disposable guest standard-library cache, never Skill code.
        if sys.version_info[:2] != (3, 12):
            raise ValueError("此示範 VM 需要 Python 3.12")
        if not compileall.compile_dir(str(fs / "usr/lib/python3.12"), quiet=2,
                                      stripdir=str(fs), prependdir="/"):
            raise ValueError("VM 標準函式庫快取建立失敗")
        work = fs / "work"
        shutil.copytree(run / "snapshot", work / "sample")
        shutil.copytree(Path(__file__).resolve().parent, work / "src/skillguard",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (work / "request.json").write_text(json.dumps(dict(slug=slug, hints=hints, limits=limits)))
        (fs / "driver.py").write_text(DRIVER)
        archive = Path(tmp) / "initrd"
        with archive.open("wb") as stream:
            subprocess.run([root / "usr/bin/cpio", "--null", "-o", "-H", "newc", "--owner=0:0"],
                           input=subprocess.check_output(["/usr/bin/find", ".", "-print0"], cwd=fs),
                           stdout=stream, stderr=subprocess.PIPE, cwd=fs, check=True)
        env = dict(PATH="/usr/bin:/bin", LD_LIBRARY_PATH=str(root / "usr/lib/x86_64-linux-gnu"),
                   QEMU_MODULE_DIR=str(root / "usr/lib/x86_64-linux-gnu/qemu"))
        cmd = [root / "usr/bin/qemu-system-x86_64", "-accel", "tcg", "-cpu", "max", "-m", "1500",
               "-vga", "none", "-nic", "none", "-no-reboot", "-display", "none", "-serial", "stdio",
               "-L", root / "usr/share/qemu", "-bios", root / "usr/share/seabios/bios-256k.bin",
               "-kernel", root / "boot/vmlinuz-6.8.0-31-generic", "-initrd", archive,
               "-append", "console=ttyS0 quiet panic=1"]
        log = subprocess.check_output(cmd, env=env, cwd=tmp, stdin=subprocess.DEVNULL,
                                      timeout=180 + limits["timeout_seconds"])
        return receive(log, run, slug)
