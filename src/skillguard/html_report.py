"""Self-contained, printable severity and evidence tables."""
from html import escape

from .user_report import EXPLAIN, RISK, ranked, sections, sandbox_settings, model_warning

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
details{margin:12px 0}article>aside{margin-bottom:18px}
.chart{margin:22px 0}article>section.risk td:first-child{width:9%}article>section.risk td:nth-child(2){width:21%}
article>section.risk td:nth-child(3){width:31%}article>section.risk td:last-child{color:#145d54}
.settings{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:8px}
.settings div{display:flex;justify-content:space-between;gap:10px;background:#eef4f8;padding:10px;font-size:14px}
.settings span{white-space:nowrap;font-weight:700}.events summary{padding:3px;font-size:13px}
.events{max-width:230px;overflow-wrap:anywhere;margin:0}.verdict aside{font-size:14px;margin-top:10px}
@media print{table.evidence th:last-child,table.evidence td:last-child{display:none}.settings{break-inside:avoid}body,main{margin:0;background:white;box-shadow:none}*{print-color-adjust:exact}article{padding:12px 0}
section{overflow:visible;break-inside:avoid}tr,.chart,aside{break-inside:avoid}h2{break-after:avoid}td,th{font-size:11px;padding:6px}}
@media(max-width:680px){main{margin:0}.chart{grid-template-columns:1fr}table{min-width:700px}}
"""


def anomalies(data, found):
    post = data["post"]
    if post["anomalies"]:
        yield f"主程序退出後，記錄到 {post['anomalies']} 次異常網路活動。"
    if post["persistence_artifacts"]:
        yield "偵測到修改自動啟動設定或留下可執行檔的跡象。請先檢查新增的檔案。"
    for item in found:
        if item["permission"] in {"CREDENTIAL_ACCESS", "SENSITIVE_FILE_READ", "API_KEY_ACCESS"}:
            for result, label in (("denied", "已被測試環境阻擋"), ("success", "在測試環境中成功")):
                count = sum(o["outcome"] == result for o in item["observations"])
                if count:
                    yield f"「{item['label']}」有 {count} 次{label}。"


def html_report(data):
    found = ranked(data)
    name = escape(data["skill"])
    assessment = data["assessment"]
    level, rating = assessment["level"], assessment["label"]
    out = ['<!doctype html><html lang="zh-Hant"><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           f'<title>{name} · SkillGuard 安全檢測報告</title><style>{CSS}</style>',
           '<main><header><small>SKILLGUARD　 /　 安全檢測報告</small>',
           f'<h1>{name}</h1></header><article>',
           f'<div class="verdict {level}"><em>綜合風險 · {rating}</em>{escape(assessment["reason"])}']
    if warning := model_warning(data):
        out.append(f'<aside>{escape(warning)}</aside>')
    out.append('</div>')
    out.append(f'<div class="chart"><div><strong>{len(found)}</strong>偵測到的操作種類</div><div>')
    for risk, label in RISK.items():
        count = sum(x["risk"] == risk for x in found)
        width = count * 100 / max(1, len(found))
        out.append(f'<div class="bar {risk}"><em>{label}風險</em><div class="track">'
                   f'<b style="width:{width:.3f}%"></b></div><span>{count} 類</span></div>')
    out.append('</div></div>')
    blocks = sections(data)
    for n in (1, 2, 3):
        title, headers, rows = blocks[n-1]
        if n == 1:
            title = "偵測到的操作與防護建議"
            headers = ("風險", "操作", "可能影響", "建議做法")
        if n == 2:
            findings = list(anomalies(data, found))
            if findings:
                out.append('<h2>測試中發現的異常行為</h2>')
                out.extend(f'<aside>{escape(note)}</aside>' for note in findings)
            out.append('<section><h2>動態檢測前的沙箱權限設定</h2><div class="settings">')
            for label, state in sandbox_settings(data):
                out.append(f'<div>{escape(label)}<span>{state}</span></div>')
            out.append('</div></section>')
        out.append('<section class="risk">' if n == 1 else '<section>')
        out.append(f'<h2>{title}</h2>')
        if n in (2, 3):
            out.append(f'<p>{EXPLAIN[n]}</p>')
        if rows:
            table = '<table class="evidence">' if n == 2 else '<table>'
            out.append(table + '<thead><tr>' + ''.join(f'<th>{h}</th>' for h in headers) + '</tr></thead><tbody>')
            seen = set()
            for idx, row in enumerate(rows):
                cells = [escape(value) for value in row]
                anchor = ''
                if n == 1:
                    risk = found[idx]["risk"]
                    ref = cells.pop(0)
                    cells[0] = f'<em class="{risk}">{cells[0]}</em>'
                    cells[1] = f'<a href="#{ref}">{cells[1]}</a>'
                if n == 2 and len(cells[-1]) > 45:
                    cells[-1] = f'<details class="events"><summary>查看編號</summary>{cells[-1]}</details>'
                if n == 2 and cells[0] not in seen:
                    seen.add(cells[0])
                    anchor = f' id="{cells[0]}"'
                out.append(f'<tr{anchor}>' + ''.join(f'<td>{v}</td>' for v in cells) + '</tr>')
            out.append('</tbody></table>')
        else:
            out.append('無可列出的紀錄。')
        out.append('</section>')

    out.append('<footer>SkillGuard　 · 　權限風險評估</footer></article></main></html>')
    return "\n".join(out)
