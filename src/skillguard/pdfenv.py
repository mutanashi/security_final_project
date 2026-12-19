"""The isolated PDF environment: fpdf2 plus Noto Sans TC, used only to print reports.

SkillGuard itself has no dependencies. `skillguard deps pdf` builds this one
optional tree, the only online step, and nothing else ever imports it:

    <deps>/pdfenv/tree-<digest>/            fpdf2 and its dependencies (read-only)
    <deps>/pdfenv/tree-<digest>/fonts/      NotoSansTC-Regular.otf, NotoSansTC-Bold.otf
    <deps>/pdfenv/tree-<digest>.json        lock: wheel sha256s, font URLs and sha256s
    <deps>/pdfenv/current.json              which tree is in use

Trust: every wheel and font is pinned here by sha256 before it is ever
downloaded (the wheel hashes are the ones PyPI publishes for these releases),
so the first download is checked against a known value, not trusted on first
use. Wheels go through SkillGuard's own pip runs with --require-hashes (binary
wheels only, so no package code runs while fetching; installed offline inside
Bubblewrap) and into this environment's own wheel folder, never the
wheelhouse that Skill dependencies share. The fonts come from a fixed commit
of notofonts/noto-cjk. Before every print the whole tree is checked against
its lock. Printing runs pdf_render.py in its own process, inside Bubblewrap
without network when that is available.
"""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import urllib.request

from .dynamic import deps

PACKAGES = ("fpdf2==2.9.0",)
# sha256 of each allowed wheel, as published on PyPI: CPython 3.12-3.14 on x86_64 and aarch64 Linux.
WHEELS = {
    "fpdf2==2.9.0": ("e57f9eb183a61bbfc1a16ccb3eb68654f9ef3de0d9a78e37015a0df2eb29ab89",),
    "fonttools==4.69.1": (
        "20e9dfac71694d9eeae48bb53c877bdf43b914794d69a769940728a1929cc835",  # py3-none-any
        "b5d90b9fac1989a85661c3e4b2a9d482f98b62b7fdc817178f117a26e7329118",  # cp312 x86_64
        "1a5db60afd86a933a755e62bef2dcdd2156ea0d7b5c501ecfaf1fbf29d733b4a",  # cp312 aarch64
        "845682da756e7d04f194778a9bdde667f34ab12da9d51068fbc752043d125150",  # cp313 x86_64
        "eecfdfc4ebd28fdc8938536516c50ebc241b5520ac4adede6fdd498defe1a829",  # cp313 aarch64
        "b8049f31d648732458a4b1c7b2e68b5ce90c7f033961990bf3dbfecfe688343c",  # cp314 x86_64
        "bdb61f68ab0eec23c7bfd8b21ada1f81a65f0bcb82a7140b3f5b63a293265b2f"),  # cp314 aarch64
    "pillow==13.0.0": (
        "42d63be3af4f9b951b199b0a9d23365d37ab14687e6d77b74940432c8515c4ca",  # cp312 x86_64
        "8bf295fe459343bc6093c8e5e0df60bfa189e0fcb775a22e2c2488fdeccc6c0d",  # cp312 aarch64
        "5f56499c1a74d2b862beb0c33b8016f99d095858455df9d21583bbbc1c15b582",  # cp313 x86_64
        "19b66ca0a4d25cc0200b381ce824c7ea090db61427315e73cfb05dbf1b35c369",  # cp313 aarch64
        "e91c2b1cbeae768c98752e67e717e283d68dae45717b41f2d91eaee648e37b7d",  # cp314 x86_64
        "5933fcea5a5ba64c686f55c886a115cbfd92f2900460784a1e79909fdbafd7b6"),  # cp314 aarch64
}


def requirements_text():
    """A --require-hashes requirements file: every package pinned, every wheel hash listed."""
    return "".join(f"{spec} " + " ".join(f"--hash=sha256:{h}" for h in hashes) + "\n"
                   for spec, hashes in WHEELS.items())
FONT_COMMIT = "f8d157532fbfaeda587e826d4cd5b21a49186f7c"
FONT_BASE = f"https://raw.githubusercontent.com/notofonts/noto-cjk/{FONT_COMMIT}/Sans/SubsetOTF/TC/"
FONTS = {  # SIL Open Font License 1.1
    "NotoSansTC-Regular.otf": "5bab0cb3c1cf89dde07c4a95a4054b195afbcfe784d69d75c340780712237537",
    "NotoSansTC-Bold.otf": "55420b259eb119bf5f2a0aadba10cf9d736c12d64ab93e78546d69ef5f43558b",
}
MAX_FONT_BYTES = 32 << 20
POINTER = "current.json"
RENDER_TIMEOUT = 120


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _tree_digest(root):
    digest = hashlib.sha256()
    for path in sorted(p for p in Path(root).rglob("*") if p.is_file() and not p.is_symlink()):
        digest.update(str(path.relative_to(root)).encode() + b"\0" + _sha256(path).encode() + b"\n")
    return digest.hexdigest()


def fetch_font(name, destination):
    """Download one pinned font over HTTPS and refuse it unless the sha256 matches."""
    url = FONT_BASE + name
    with urllib.request.urlopen(url, timeout=60) as response:  # fixed https URL, nothing user-supplied
        data = response.read(MAX_FONT_BYTES + 1)
    if len(data) > MAX_FONT_BYTES:
        raise ValueError(f"{name}: larger than expected")
    actual = hashlib.sha256(data).hexdigest()
    if actual != FONTS[name]:
        raise ValueError(f"{name}: sha256 {actual} does not match the pinned {FONTS[name]}")
    Path(destination).write_bytes(data)
    return {"name": name, "url": url, "sha256": actual, "size": len(data), "license": "OFL-1.1"}


def build(store, bwrap, logs):
    """Download and install the PDF environment into a new read-only tree; returns the lock."""
    store = Path(store)
    wheel = deps.pip_wheel(store)
    if wheel is None:
        raise ValueError("pip is missing from the package store: run ./bootstrap.sh")
    if not bwrap:
        raise ValueError("bubblewrap is required to build the PDF environment")
    home = store / "pdfenv"
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    wheels = home / "wheels"  # this environment's own: never the wheelhouse Skill dependencies share
    wheels.mkdir(mode=0o700, exist_ok=True)
    log = Path(logs) / "pdfenv.log"
    with tempfile.TemporaryDirectory(prefix=".build-", dir=home) as work:
        work = Path(work)
        requested = work / "req.txt"
        requested.write_text(requirements_text(), encoding="utf-8")
        reqs = ["--ro-bind", str(requested), "/req.txt"]
        code = deps.run_pip(bwrap, wheel, ["download", "--only-binary=:all:", "--require-hashes", "--no-deps",
                                           "--dest", "/dl", "-r", "/req.txt"],
                            [*reqs, "--bind", str(wheels), "/dl"],
                            network=True, timeout=deps.DOWNLOAD_TIMEOUT, log=log)
        if code != 0:
            raise ValueError(f"download failed or a wheel did not match its pinned sha256 (see {log})")
        downloaded = sorted(path.name for path in wheels.glob("*.whl"))
        tree = work / "tree"
        tree.mkdir()
        code = deps.run_pip(bwrap, wheel, ["install", "--no-index", "--find-links", "/pdfwheels",
                                           "--only-binary=:all:", "--require-hashes", "--no-deps",
                                           "--no-compile", "--target", "/target", "-r", "/req.txt"],
                            [*reqs, "--ro-bind", str(wheels), "/pdfwheels", "--bind", str(tree), "/target"],
                            network=False, timeout=deps.INSTALL_TIMEOUT, log=log)
        if code != 0:
            raise ValueError(f"offline install failed (see {log})")
        shutil.rmtree(tree / "bin", ignore_errors=True)
        (tree / "fonts").mkdir()
        fonts = [fetch_font(name, tree / "fonts" / name) for name in FONTS]
        pinned = {h for hashes in WHEELS.values() for h in hashes}
        used = {path.name: _sha256(path) for path in wheels.glob("*.whl")}
        packages = []
        for package in deps.installed_packages(tree):
            stem = package["name"].lower().replace("-", "_") + "-" + package["version"] + "-"
            wheel_name = next((name for name in used if name.lower().startswith(stem)), None)
            digest = used.get(wheel_name)
            if digest not in pinned:  # pip checked this already; a second, independent look
                raise ValueError(f"{package['name']}: installed wheel is not one of the pinned files")
            packages.append({**package, "wheel": wheel_name, "sha256": digest, "pinned": True})
        digest = _tree_digest(tree)
        final = home / f"tree-{digest[:16]}"
        lock = {"schema_version": "1.0", "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "tree": final.name, "tree_sha256": digest, "requested": list(WHEELS),
                "packages": packages, "fonts": fonts, "downloaded": downloaded,
                "note": "Used only to print analysis reports to PDF; SkillGuard never imports it."}
        if not final.exists():
            tree.rename(final)
            for path in (final, *final.rglob("*")):
                if not path.is_symlink():
                    path.chmod(0o555 if path.is_dir() else 0o444)
        (home / f"{final.name}.json").write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
        partial = home / (POINTER + ".partial")
        partial.write_text(json.dumps({"tree": final.name}) + "\n", encoding="utf-8")
        partial.replace(home / POINTER)
    return lock


def current(store=None):
    """(tree, lock) of the built PDF environment, or None when it is not built."""
    home = Path(store or deps.default_store()) / "pdfenv"
    try:
        name = json.loads((home / POINTER).read_text(encoding="utf-8"))["tree"]
        lock = json.loads((home / f"{name}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError):
        return None
    tree = home / name
    return (tree, lock) if (tree / "fonts").is_dir() else None


def check(tree, lock):
    """Refuse an environment that no longer matches its lock: any package file or font changed."""
    for font in lock["fonts"]:
        if _sha256(tree / "fonts" / font["name"]) != font["sha256"] or font["sha256"] != FONTS.get(font["name"]):
            raise ValueError(f"PDF 環境的字型 {font['name']} 被改過，請重新執行 skillguard deps pdf")
    if _tree_digest(tree) != lock["tree_sha256"]:
        raise ValueError("PDF 環境的檔案被改過（和鎖定檔不符），請重新執行 skillguard deps pdf")


def sandbox_command(tree, script, scratch, args):
    """Run script with the PDF environment: inside Bubblewrap with no network, seeing only the
    system paths, the environment (read-only), the script and its scratch folder."""
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return ([shutil.which("python3") or "python3", "-sB", str(script), *args],
                {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(tree), "HOME": str(scratch)})
    from .dynamic.sandbox_worker import SYSTEM_PATHS

    command = [bwrap, "--unshare-all", "--die-with-parent", "--new-session", "--clearenv", "--cap-drop", "ALL"]
    for name in SYSTEM_PATHS:
        if Path(name).exists():
            command += ["--ro-bind", name, name]
    command += ["--ro-bind", str(tree), "/pdfenv", "--ro-bind", str(script), "/render.py",
                "--bind", str(scratch), "/work", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                "--setenv", "HOME", "/tmp", "--setenv", "PYTHONPATH", "/pdfenv", "--chdir", "/work",
                "--", "/usr/bin/python3", "-sB", "/render.py", *args]
    return command, None


def render(document, store=None):
    """Print a report document (report_export.report_document) to PDF bytes."""
    found = current(store)
    if found is None:
        raise ValueError("PDF 環境還沒建立：先執行 skillguard deps pdf")
    tree, lock = found
    check(tree, lock)
    renderer = Path(__file__).with_name("pdf_render.py")
    with tempfile.TemporaryDirectory(prefix="skillguard-pdf-") as scratch:
        scratch = Path(scratch)
        # ensure_ascii: any character, even a lone surrogate, reaches the renderer as a JSON escape
        (scratch / "document.json").write_text(json.dumps(document), encoding="utf-8")
        inside = shutil.which("bwrap") is not None
        args = (["/work/document.json", "/pdfenv/fonts", "/work/report.pdf"] if inside else
                [str(scratch / "document.json"), str(tree / "fonts"), str(scratch / "report.pdf")])
        command, environment = sandbox_command(tree, renderer, scratch, args)
        result = subprocess.run(command, cwd=scratch, env=environment, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=RENDER_TIMEOUT)
        pdf = scratch / "report.pdf"
        if result.returncode != 0 or not pdf.is_file():
            reason = result.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or ["沒有輸出"]
            raise ValueError(f"PDF 產生失敗：{reason[0]}")
        content = pdf.read_bytes()
    if not content.startswith(b"%PDF-"):
        raise ValueError("PDF 產生失敗：輸出不是 PDF")
    return content
