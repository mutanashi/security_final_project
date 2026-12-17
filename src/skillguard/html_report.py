"""Self-contained, printable severity and evidence tables."""
from html import escape

from .user_report import EXPLAIN, verdict, FOOTER, RISK, notices, ranked, sections

CSS = """
*{box-sizing:border-box}body{margin:0;background:#eef2f5;color:#192f42;font:15px/1.6 system-ui,"Microsoft JhengHei",sans-serif}
main{max-width:1150px;margin:32px auto;background:white;box-shadow:0 8px 32px #18344813}
header{background:#112d40;color:white;padding:30px 5%;border-top:5px solid #27beac}
header small{color:#8ae0d7;letter-spacing:3px;font-weight:bold}h1{margin:8px 0 0;font-size:28px}
article{padding:3% 5%}section{margin:0 0 32px;overflow:auto}h2{font-size:18px;margin:0 0 12px}
i{color:#117468;font:bold 14px monospace;margin-right:12px}
.chart{display:grid;grid-template-columns:1fr 3fr;align-items:center;margin-bottom:22px}
strong{font-size:48px;display:block;line-height:1.2}
.bar{display:grid;grid-template-columns:78px auto 54px;align-items:center;gap:8px;margin:5px 0;font-size:14px}
.track{background:#edf1f4;border-radius:3px;overflow:hidden}b{display:block;height:12px}
.critical{--ink:#94203d}.high{--ink:#bb411c}.medium{--ink:#936300}.low{--ink:#167169}
b{background:var(--ink)}em{color:var(--ink);font-style:normal;font-weight:bold;white-space:nowrap}
aside{border-left:4px solid #cb831c;background:#fff6e6;padding:9px 14px;margin:6px 0;color:#664114}
table{border-collapse:collapse;width:100%;text-align:left;font-size:14px}
th,td{border-bottom:1px solid #dfe6eb;padding:11px 9px;vertical-align:top;overflow-wrap:anywhere}
th{background:#e8eff3;color:#36516a;white-space:nowrap}tr:nth-child(even){background:#f8fafb}
td:first-child{font-weight:bold;white-space:nowrap}td:nth-child(2){min-width:64px}
.risk td:nth-child(3){min-width:105px;font-weight:bold}.risk td:last-child{min-width:105px}
code{font-size:13px;color:#38556c}footer{border-top:1px solid #aac1cb;color:#496276;padding:16px 0;font-size:13px}
.verdict{border-left:5px solid var(--ink);padding:12px 18px;background:#f4f7fa;margin-bottom:24px}
.verdict em{font-size:24px;display:block}summary{cursor:pointer;padding:12px;background:#eef4f8;font-weight:bold}
tr:target{outline:2px solid #167169}p{color:#465f72}a{color:#00695e}
@media print{body,main{margin:0;background:white;box-shadow:none}*{print-color-adjust:exact}article{padding:12px 0}
section{overflow:visible}tr,.chart,aside{break-inside:avoid}h2{break-after:avoid}td,th{font-size:11px;padding:6px}}
@media(max-width:680px){main{margin:0}.chart{grid-template-columns:1fr}table{min-width:700px}}
"""


def html_report(data):
    found = ranked(data)
    level, rating, reason = verdict(data, found)
    name = escape(data["skill"])
    out = ['<!doctype html><html lang="zh-Hant"><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           f'<title>{name} · 權限風險檢測報告</title><style>{CSS}</style>',
           '<main><header><small>SKILLGUARD　 /　 PERMISSION REVIEW</small>',
           f'<h1>{name}　權限風險檢測報告</h1></header><article>',
           f'<div class="verdict {level}"><em>{rating}</em>{escape(reason)}</div>',
           f'<div class="chart"><div><strong>{len(found)}</strong>偵測到的操作種類</div><div>']
    for risk, label in RISK.items():
        count = sum(x["risk"] == risk for x in found)
        width = count * 100 / max(1, len(found))
        out.append(f'<div class="bar {risk}"><em>{label}風險</em><div class="track">'
                   f'<b style="width:{width:.3f}%"></b></div><span>{count} 類</span></div>')
    out.append('</div></div>')
    for n, (title, headers, rows) in enumerate(sections(data), 1):
        if n == 3:
            out.append(f'<details><summary>{title}</summary><section>')
        else:
            out.append(f'<section><h2><i>{n if n < 3 else 3:02}</i>{title}</h2>')
        if n in EXPLAIN:
            out.append(f'<p>{EXPLAIN[n]}</p>')
        if rows:
            kind = "risk" if n == 1 else "detail"
            out.append(f'<table class="{kind}"><thead><tr>' +
                       ''.join(f'<th>{h}</th>' for h in headers) + '</tr></thead><tbody>')
            for idx, row in enumerate(rows):
                cells = [escape(value) for value in row]
                if n == 1:
                    risk = found[idx]["risk"]
                    cells[1] = f'<em class="{risk}">{cells[1]}</em>'
                    cells[0] = f'<a href="#{cells[0]}">{cells[0]}</a>'
                if n == 2:
                    cells[-1] = f'<code>{cells[-1]}</code>'
                anchor = f' id="{cells[0]}"' if n == 2 else ''
                out.append(f'<tr{anchor}>' + ''.join(f'<td>{v}</td>' for v in cells) + '</tr>')
            out.append('</tbody></table>')
        else:
            out.append('無可列出的紀錄。')
        if n == 1:
            out.extend(f'<aside>{escape(note)}</aside>' for note in notices(data, found))
        out.append('</section>' + ('</details>' if n == 3 else ''))
    out.append(f'<footer>{FOOTER}　風險等級採用靜態掃描器的權限定義。</footer></article></main></html>')
    return "\n".join(out)
