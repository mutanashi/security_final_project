"""The isolated PDF environment: fpdf2 plus Noto Sans TC, used only to print reports.

SkillGuard itself has no dependencies. `skillguard deps pdf` builds this one
optional tree, the only online step, and nothing else ever imports it:

    <deps>/pdfenv/tree-<digest>/            fpdf2 and its dependencies (read-only)
    <deps>/pdfenv/tree-<digest>/fonts/      NotoSansTC-Regular.otf, NotoSansTC-Bold.otf
    <deps>/pdfenv/tree-<digest>.json        lock: wheel sha256s, font URLs and sha256s
    <deps>/pdfenv/current.json              which tree is in use

Wheels come through SkillGuard's own pip runs (binary wheels only, so no
package code runs while fetching; installed offline inside Bubblewrap). The
fonts come from a fixed commit of notofonts/noto-cjk and must match the
sha256 pinned here. Printing runs pdf_render.py in its own process, inside
Bubblewrap without network when that is available.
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
    log = Path(logs) / "pdfenv.log"
    with tempfile.TemporaryDirectory(prefix=".build-", dir=home) as work:
        work = Path(work)
        requested = work / "req.txt"
        requested.write_text("\n".join(PACKAGES) + "\n", encoding="utf-8")
        reqs = ["--ro-bind", str(requested), "/req.txt"]
        fetched = work / "dl"
        fetched.mkdir()
        code = deps.run_pip(bwrap, wheel, ["download", "--only-binary=:all:", "--dest", "/dl",
                                           "--find-links", "/wheels", "-r", "/req.txt"],
                            [*reqs, "--ro-bind", str(store / "wheels"), "/wheels", "--bind", str(fetched), "/dl"],
                            network=True, timeout=deps.DOWNLOAD_TIMEOUT, log=log)
        downloaded = deps.promote(fetched, store)
        if code != 0:
            raise ValueError(f"download failed (see {log})")
        tree = work / "tree"
        tree.mkdir()
        code = deps.run_pip(bwrap, wheel, ["install", "--no-index", "--find-links", "/wheels",
                                           "--only-binary=:all:", "--no-compile", "--target", "/target",
                                           "-r", "/req.txt"],
                            [*reqs, "--ro-bind", str(store / "wheels"), "/wheels", "--bind", str(tree), "/target"],
                            network=False, timeout=deps.INSTALL_TIMEOUT, log=log)
        if code != 0:
            raise ValueError(f"offline install failed (see {log})")
        shutil.rmtree(tree / "bin", ignore_errors=True)
        (tree / "fonts").mkdir()
        fonts = [fetch_font(name, tree / "fonts" / name) for name in FONTS]
        packages = deps.resolved_wheels(store, deps.installed_packages(tree))
        digest = _tree_digest(tree)
        final = home / f"tree-{digest[:16]}"
        lock = {"schema_version": "1.0", "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "tree": final.name, "tree_sha256": digest, "requested": list(PACKAGES),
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


def render(document, store=None):
    """Print a report document (report_export.report_document) to PDF bytes."""
    found = current(store)
    if found is None:
        raise ValueError("PDF 環境還沒建立：先執行 skillguard deps pdf")
    tree, lock = found
    for font in lock["fonts"]:  # the fonts must still be the pinned files
        if _sha256(tree / "fonts" / font["name"]) != font["sha256"]:
            raise ValueError(f"PDF 環境的字型 {font['name']} 被改過，請重新執行 skillguard deps pdf")
    renderer = Path(__file__).with_name("pdf_render.py")
    with tempfile.TemporaryDirectory(prefix="skillguard-pdf-") as scratch:
        scratch = Path(scratch)
        (scratch / "document.json").write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")
        bwrap = shutil.which("bwrap")
        if bwrap:
            command = [bwrap, "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
                       "--cap-drop", "ALL"]
            from .dynamic.sandbox_worker import SYSTEM_PATHS
            for name in SYSTEM_PATHS:
                if Path(name).exists():
                    command += ["--ro-bind", name, name]
            command += ["--ro-bind", str(tree), "/pdfenv", "--ro-bind", str(renderer), "/render.py",
                        "--bind", str(scratch), "/work", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                        "--setenv", "HOME", "/tmp", "--setenv", "PYTHONPATH", "/pdfenv", "--chdir", "/work",
                        "--", "/usr/bin/python3", "-sB", "/render.py",
                        "/work/document.json", "/pdfenv/fonts", "/work/report.pdf"]
            environment = None
        else:
            command = [shutil.which("python3") or "python3", "-sB", str(renderer),
                       str(scratch / "document.json"), str(tree / "fonts"), str(scratch / "report.pdf")]
            environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(tree),
                           "HOME": str(scratch)}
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
