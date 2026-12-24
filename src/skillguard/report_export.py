"""HTML and PDF copies of the analysis report the TUI ends on.

All three show the same sections (report_sections.py), so they never disagree: the
menu folds the explanations, the page can search, filter and sort them by risk, and the PDF
puts the text first and the explanations in its appendix. Everything a Skill
wrote reaches the page escaped. PDFs come from the isolated PDF environment
(pdfenv: fpdf2 + Noto Sans TC, built by `skillguard deps pdf`); without it, a
local headless Chromium, or Edge from WSL, prints the HTML, after the
runtime/policy-report branch's exporter. Files are never overwritten.
"""

from datetime import datetime, timezone
from html import escape
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import subprocess
import tempfile
import time

CSS = """
*{box-sizing:border-box}
body{margin:0;background:#eef2f5;color:#192f42;font:15px/1.6 system-ui,"Noto Sans CJK TC","Microsoft JhengHei",sans-serif}
main{max-width:1100px;margin:32px auto;background:#fff;box-shadow:0 8px 32px #18344813}
header{background:#112d40;color:#fff;padding:28px 5%;border-top:5px solid #27beac}
header small{color:#8ae0d7;letter-spacing:3px;font-weight:bold}
h1{margin:6px 0 0;font-size:26px}header p{margin:4px 0 0;color:#b9d3df;font-size:13px}
article{padding:24px 5%}
.verdict{border-left:6px solid #1c7c6f;background:#f2f8f7;padding:14px 18px;margin:0 0 24px}
.verdict.bad{border-color:#a3203a;background:#fdf1f3}
.verdict strong{display:block;font-size:19px}.verdict span{display:block;color:#3e566a;margin-top:4px}
h2{font-size:18px;margin:28px 0 8px;padding-bottom:4px;border-bottom:2px solid #dfe6eb}
.row{white-space:pre-wrap;font-family:"Noto Sans Mono CJK TC","Sarasa Mono TC",ui-monospace,Consolas,monospace;
     font-size:13px;margin:0;padding:2px 0}
.header{font-weight:bold;background:#e8eff3}.dim{color:#5d7385;font-size:12px}
.danger{color:#a3203a;font-weight:bold}
details{margin:2px 0 6px}summary{cursor:pointer;list-style:none}summary::-webkit-details-marker{display:none}
summary .row::before{content:"▸ ";color:#1c7c6f}details[open] summary .row::before{content:"▾ "}
.detail{margin:4px 0 10px 18px;padding:8px 12px;background:#f6f9fb;border-left:3px solid #c7d6df}
.tag{display:inline-block;font:11px/1.4 ui-monospace,monospace;background:#e3eef2;color:#205063;
     border-radius:3px;padding:0 5px;margin-left:4px;white-space:nowrap}
footer{border-top:1px solid #c7d6df;color:#5d7385;padding:14px 5%;font-size:12px}
nav{position:sticky;top:0;z-index:1;background:#fff;border-bottom:1px solid #c7d6df;padding:10px 5%;
    display:flex;flex-wrap:wrap;gap:6px 14px;align-items:center;font-size:13px}
nav a{color:#1c7c6f;text-decoration:none}nav #find{flex:1 1 200px;padding:5px 8px;border:1px solid #c7d6df;border-radius:4px;font:inherit}
nav button{font:inherit;padding:4px 10px;border:1px solid #1c7c6f;border-radius:4px;background:#fff;color:#1c7c6f;cursor:pointer}
nav button[aria-pressed=true]{background:#1c7c6f;color:#fff}
article.sorted summary .row[data-from]::after{content:"　" attr(data-from);color:#5d7385;font-weight:normal;font-size:12px}
h2{scroll-margin-top:90px}[hidden]{display:none!important}
@media print{nav{display:none}body,main{margin:0;background:#fff;box-shadow:none}*{print-color-adjust:exact}
  details,.verdict{break-inside:avoid}h2{break-after:avoid}summary .row::before{content:""}}
"""

# Search, filter and sort only hide or move lines of this page; nothing is loaded or sent.
# Sorting lists the items that can be opened, from every section; pressing again restores the page.
SCRIPT = """
const find=document.getElementById('find'),risky=document.getElementById('risky'),count=document.getElementById('count');
const sort=document.getElementById('sort'),article=document.querySelector('article'),page=[...article.children];
const items=[...document.querySelectorAll('article>.row,article>details')];
const names=['嚴重','高','中','需留意（沒有分級）','其他（沒有風險標記）'];
const danger=e=>e.matches('.danger,[data-level]')||!!e.querySelector('summary .danger');
const rank=e=>e.dataset.level!==undefined?+e.dataset.level:danger(e)?3:4;
// the conclusion is already in the box on top, which stays
const listed=items.filter(e=>e.matches('details')&&!e.querySelector('[data-from^="1."]'));
const groups=names.map((name,n)=>{const head=document.createElement('h2');head.textContent=name;
return{head,members:listed.filter(e=>rank(e)===n)}});
let sorted=false;
function show(){const q=find.value.trim().toLowerCase();let n=0;for(const e of items){
const hit=(!q||e.textContent.toLowerCase().includes(q))&&(!risky.checked||danger(e));
e.hidden=!hit;n+=hit&&(!sorted||listed.includes(e))}
for(const g of groups)g.head.hidden=g.members.every(e=>e.hidden);
count.textContent=q||risky.checked?n+' 項符合':''}
function order(on){sorted=on;sort.setAttribute('aria-pressed',on);sort.textContent=on?'恢復原本順序':'依風險排序';
article.classList.toggle('sorted',on);
article.replaceChildren(...(on?[page[0],...groups.flatMap(g=>[g.head,...g.members])]:page));show()}
find.addEventListener('input',show);risky.addEventListener('change',show);
sort.addEventListener('click',()=>order(!sorted));
for(const a of document.querySelectorAll('nav a'))a.addEventListener('click',()=>{if(sorted)order(false)});
"""
SECTION = re.compile(r"^[①②③④⑤]")


def _rows_html(rows, unfold=False):
    out, section = [], ""
    for row in rows:
        text = row["text"]
        if not text.strip():
            continue
        if row["style"] == "section" or SECTION.match(text):
            section = text.strip()
            anchor = f' id="{escape(row["id"])}"' if row.get("id") else ""
            out.append(f"<h2{anchor}>{escape(text.strip())}</h2>")
            continue
        tags = "".join(f'<span class="tag">{escape(t)}</span>' for t in row.get("tags") or ())
        level = "" if row.get("level") is None else f' data-level="{int(row["level"])}"'
        source = f' data-from="{escape(section)}"' if row.get("detail") and section else ""
        line = f'<p class="row {escape(row["style"])}"{source}>{escape(text)}{tags}</p>'
        if row.get("detail"):
            body = "".join(f'<p class="row">{escape(d)}</p>' for d in row["detail"])
            out.append(f'<details{level}{' open' if unfold else ''}><summary>{line}</summary><div class="detail">{body}</div></details>')
        else:
            out.append(line)
    return "\n".join(out)


def _encodable(value):
    """Lone surrogates (from a Skill-controlled name) cannot be written as UTF-8: escape them."""
    if isinstance(value, str):
        return "".join(f"\\u{ord(ch):04x}" if 0xD800 <= ord(ch) <= 0xDFFF else ch for ch in value)
    if isinstance(value, list):
        return [_encodable(item) for item in value]
    if isinstance(value, dict):
        return {key: _encodable(item) for key, item in value.items()}
    return value


def report_document(output, slug, generated=None):
    """Everything the HTML and PDF copies show, as plain data: the TUI's rows
    (whose details already hold the leak evidence) and the conclusion."""
    from . import tui

    lines, rows = tui.report_content(output, slug)
    conclusion = next((line for line in lines if line.startswith("結論：")), "")
    generated = generated or datetime.now(timezone.utc).astimezone()
    return _encodable({"slug": slug, "generated": generated.strftime("%Y-%m-%d %H:%M %Z"),
            "conclusion": conclusion, "next_step": next((line for line in lines if line.startswith("下一步：")), ""),
            "bad": conclusion.startswith("結論：不要"),
            "rows": [{key: row.get(key) for key in ("text", "detail", "style", "tags", "folded", "level", "id")} for row in rows],
            "footer": f"SkillGuard 在隔離沙箱中執行 Skill：誘餌檔案與金鑰皆為假資料。報告資料夾：{output}"})


def html_report(output, slug, generated=None, document=None, unfold=False):
    """The analysis report as one self-contained, printable HTML page."""
    doc = document or report_document(output, slug, generated)
    nav = "".join(f'<a href="#{escape(row["id"])}">{escape(row["text"])}</a>' for row in doc["rows"] if row.get("id"))
    return f"""<!DOCTYPE html>
<html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SkillGuard 分析報告 — {escape(doc["slug"])}</title><style>{CSS}</style></head>
<body><main>
<header><small>SKILLGUARD 分析報告</small><h1>{escape(doc["slug"])}</h1>
<p>產生時間 {escape(doc["generated"])}　內容與選單裡的分析報告相同，點 ▸ 展開說明與證據</p></header>
<nav>{nav}<input id="find" type="search" placeholder="搜尋檔名、權限、網址…" aria-label="搜尋">
<label><input id="risky" type="checkbox"> 只看有風險的</label>
<button id="sort" type="button" aria-pressed="false">依風險排序</button><span id="count"></span></nav>
<article>
<div class="verdict{' bad' if doc["bad"] else ''}"><strong>{escape(doc["conclusion"])}</strong><span>{escape(doc["next_step"])}</span></div>
{_rows_html(doc["rows"], unfold)}
</article>
<footer>{escape(doc["footer"])}</footer>
</main><script>{SCRIPT}</script></body></html>
"""


def _windows_temp():
    # Known folders only: no report data or user input reaches PowerShell.
    powershell = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
    if not Path(powershell).is_file() or not os.getenv("WSL_INTEROP"):
        return None
    try:
        result = subprocess.check_output(
            [powershell, "-NoProfile", "-NonInteractive", "-Command",
             "[Console]::OutputEncoding=[Text.Encoding]::UTF8; [IO.Path]::GetTempPath()"],
            cwd="/mnt/c/Windows", timeout=10, stderr=subprocess.DEVNULL)
        path = result.decode("utf-8-sig").strip()
        if re.match(r"^[A-Za-z]:\\", path):
            folder = Path(subprocess.check_output(["/usr/bin/wslpath", "-u", path], timeout=5, text=True).strip())
            if folder.is_absolute() and folder.is_dir():
                return folder
    except (OSError, subprocess.SubprocessError, UnicodeError):
        pass
    return None


class NoPdfGenerator(ValueError):
    """Neither the PDF environment nor a browser is available; export falls back to HTML."""


BROWSERS = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "microsoft-edge")
WSL_EDGE = "/mnt/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"


def find_browser():
    """(browser, windows temp folder or None); raises when there is none."""
    browser = next((shutil.which(name) for name in BROWSERS if shutil.which(name)), None)
    if browser:
        return browser, None
    temp = _windows_temp()
    if temp and Path(WSL_EDGE).is_file():
        return WSL_EDGE, temp
    raise NoPdfGenerator("找不到 Chromium／Chrome，也找不到 WSL 可用的 Edge")


def pdf_bytes(html):
    """Print the page to PDF with a headless browser, offline, in a throwaway profile."""
    browser, temp = find_browser()
    with tempfile.TemporaryDirectory(dir=temp, ignore_cleanup_errors=True) as scratch:
        folder = Path(scratch)
        source, pdf = folder / "report.html", folder / "report.pdf"
        source.write_text(html, encoding="utf-8")
        base = (PureWindowsPath(subprocess.check_output(["/usr/bin/wslpath", "-w", scratch], text=True,
                                                        timeout=5).strip()) if temp else folder)
        command = [browser, "--headless", "--disable-gpu", "--no-first-run", "--disable-extensions",
                   "--disable-background-networking", "--no-pdf-header-footer",
                   f"--user-data-dir={base / 'profile'}", f"--print-to-pdf={base / pdf.name}",
                   (base / source.name).as_uri()]
        subprocess.run(command, cwd=scratch, timeout=60, check=True, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            if pdf.is_file():
                content = pdf.read_bytes()
                if content.startswith(b"%PDF-") and content.rstrip().endswith(b"%%EOF"):
                    return content
            time.sleep(0.1)
    raise ValueError("瀏覽器沒有產生完整的 PDF；請改存 HTML，用瀏覽器列印成 PDF。")


def save_new(folder, stem, suffix, payload):
    """Write payload to folder/stem.suffix, or stem-2, stem-3…: never overwrite."""
    folder = Path(folder).expanduser().absolute()
    folder.mkdir(parents=True, exist_ok=True)
    for number in range(1, 1001):
        path = folder / f"{stem}{f'-{number}' if number > 1 else ''}.{suffix}"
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
    raise ValueError("同名檔案太多，請換一個資料夾。")


def pdf_from(document, html):
    """The isolated PDF environment (fpdf2 + Noto Sans TC) when built, else a browser."""
    from . import pdfenv

    if pdfenv.current() is not None:
        return pdfenv.render(document)  # a tampered environment raises here: never falls back silently
    return pdf_bytes(html)


FALLBACK_NOTE = "沒有 PDF 環境也沒有瀏覽器，已改存 HTML（執行 skillguard deps pdf 即可產生 PDF）"


def export(output, slug, fmt, folder=None):
    """Save the analysis report as HTML or PDF (in the report folder by default).
    With no way to make a PDF it saves HTML instead: the returned path's suffix says which."""
    if fmt not in ("html", "pdf"):
        raise ValueError("只支援 HTML 或 PDF")
    document = report_document(output, slug)
    if fmt == "pdf":
        from .report_sections import on_paper

        document["rows"] = on_paper(document["rows"])
    html = html_report(output, slug, document=document, unfold=fmt == "pdf")  # paper cannot be unfolded
    stem = re.sub(r"[^\w-]", "_", slug)[:80] + "_analysis_report"
    if fmt == "pdf":
        try:
            return save_new(folder or output, stem, "pdf", pdf_from(document, html))
        except NoPdfGenerator:
            fmt = "html"
    return save_new(folder or output, stem, fmt, html.encode("utf-8"))
