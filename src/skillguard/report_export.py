"""Local, no-overwrite exports from the same assessment shown in the TUI."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

from .html_report import html_report


def _windows_folder(which):
    # Query known folders only. No report data or user input enters PowerShell.
    powershell = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
    if not Path(powershell).is_file() or not os.getenv("WSL_INTEROP"):
        return None
    expression = {
        "temp": "[IO.Path]::GetTempPath()",
        "downloads": "(New-Object -ComObject Shell.Application).NameSpace('shell:Downloads').Self.Path",
    }[which]
    try:
        result = subprocess.check_output(
            [powershell, "-NoProfile", "-NonInteractive", "-Command",
             "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + expression],
            cwd="/mnt/c/Windows", timeout=10, stderr=subprocess.DEVNULL)
        path = result.decode("utf-8-sig").strip()
        if re.match(r"^[A-Za-z]:\\", path):
            folder = Path(subprocess.check_output(
                ["/usr/bin/wslpath", "-u", path], timeout=5, text=True).strip())
            if folder.is_absolute() and folder.is_dir():
                return folder
    except (OSError, subprocess.SubprocessError, UnicodeError):
        pass
    return None


def downloads():
    return _windows_folder("downloads") or Path.home() / "Downloads"


def pdf_bytes(html):
    browser = next((shutil.which(k) for k in ("chromium", "chromium-browser", "google-chrome")
                    if shutil.which(k)), None)
    temp = None
    if not browser:
        browser = "/mnt/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"
        temp = _windows_folder("temp")
        if not temp or not Path(browser).is_file():
            raise ValueError("找不到 Chromium 或 WSL 可用的 Edge，請下載 HTML 後列印為 PDF。")
    with tempfile.TemporaryDirectory(dir=temp, ignore_cleanup_errors=True) as scratch:
        folder = Path(scratch)
        source, pdf = folder / "report.html", folder / "report.pdf"
        source.write_text(html, encoding="utf8")
        if temp:
            from pathlib import PureWindowsPath
            base = PureWindowsPath(subprocess.check_output(
                ["/usr/bin/wslpath", "-w", scratch], text=True, timeout=5).strip())
        else:
            base = folder
        cmd = [browser, "--headless", "--disable-gpu", "--no-first-run",
               "--disable-background-networking", "--no-pdf-header-footer",
               f"--user-data-dir={base / 'profile'}", f"--print-to-pdf={base / pdf.name}",
               (base / source.name).as_uri()]
        subprocess.run(cmd, cwd=scratch, timeout=45, check=True, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            if pdf.is_file():
                content = pdf.read_bytes()
                if content.startswith(b"%PDF-") and content.rstrip().endswith(b"%%EOF"):
                    return content
            time.sleep(.1)
        raise ValueError("瀏覽器未產生完整 PDF，請下載 HTML 後列印。")


def export_report(data, fmt, folder):
    if fmt not in ("html", "pdf"):
        raise ValueError("只支援 HTML 或 PDF")
    stem = re.sub(r"[^\w-]", "_", data["skill"])[:80] + "_user_report"
    folder = Path(folder).expanduser().absolute()
    folder.mkdir(parents=True, exist_ok=True)
    html = html_report(data)
    payload = html.encode("utf8") if fmt == "html" else pdf_bytes(html)
    for n in range(1, 1001):
        path = folder / (stem + (f"-{n}" if n > 1 else "") + "." + fmt)
        try:
            stream = path.open("xb")
        except FileExistsError:
            continue
        try:
            with stream:
                stream.write(payload)
        except OSError:
            path.unlink(missing_ok=True)
            raise
        return path
    raise ValueError("同名檔案過多，請更換下載目錄。")
