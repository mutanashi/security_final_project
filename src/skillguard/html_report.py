"""Self-contained, printable severity and evidence tables."""
from html import escape

from .user_report import FOOTER, RISK, findings, ranked, sandbox_settings, scan_notes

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
footer{border-top:1px solid #aac1cb;color:#496276;padding:16px 0;font-size:13px}
.verdict{border-left:5px solid var(--ink);padding:12px 18px;background:#f4f7fa;margin-bottom:24px}
.verdict em{font-size:24px;display:block}
div:target{outline:2px solid #167169}p{color:#465f72}a{color:#00695e}
article>aside{margin-bottom:18px}
.chart{margin:22px 0}article>section.risk td:first-child{width:9%}article>section.risk td:nth-child(2){width:21%}
article>section.risk td:nth-child(3){width:31%}article>section.risk td:last-child{color:#145d54}
.settings{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:8px}
.settings div{display:flex;justify-content:space-between;gap:10px;background:#eef4f8;padding:10px;font-size:14px}
.settings span{white-space:nowrap;font-weight:700}

.finding{padding:14px 18px;border:1px solid #dfe6eb;border-left:4px solid var(--ink);margin:12px 0}
h3{margin:0 0 6px;font-size:16px}h3 em{font-size:13px;margin-left:12px}
dl{display:grid;grid-template-columns:auto 1fr;gap:4px 20px;font-size:14px;margin:8px 0}
dt{color:#50657a}dd{margin:0;overflow-wrap:anywhere}.notes{padding-top:12px;border-top:1px solid #dfe6eb}

.locations{list-style:none;margin:0;padding:0}
.locations li{display:flex;align-items:baseline;gap:12px;padding:2px 0}
.locations code{font-size:13px;color:#28445d;overflow-wrap:anywhere}
.locations span{white-space:nowrap;font-size:12px;color:#526b80}
.more summary{cursor:pointer;color:#00695e;font-weight:600;padding:4px 0;width:fit-content}
.more summary:hover{text-decoration:underline}
.more .hide,.more[open] .show,.print-count{display:none}
.more[open] .hide{display:inline}
@media print{section{margin-bottom:16px}.finding{margin:8px 0;padding:8px 14px}dl{font-size:13px;margin:5px 0}footer{padding:6px 0}.more{display:none}.print-count{display:block;color:#526b80}.settings{break-inside:avoid}body,main{margin:0;background:white;box-shadow:none}*{print-color-adjust:exact}article{padding:12px 0}
section{overflow:visible}.finding,.settings{break-inside:avoid}tr,.chart,aside{break-inside:avoid}h2{break-after:avoid}td,th{font-size:11px;padding:6px}}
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


def code_locations(locations, fallback):
    if not locations:
        return escape(fallback)

    def listing(items):
        rows = []
        for loc in items:
            line = f"<span>第 {escape(str(loc['line']))} 行</span>" if loc["line"] else ""
            rows.append(f"<li><code>{escape(loc['file'])}</code>{line}</li>")
        return '<ul class="locations">' + "".join(rows) + "</ul>"

    preview = listing(locations[:3])
    if len(locations) <= 3:
        return preview
    remaining = len(locations) - 3
    return (preview + '<details class="more"><summary>'
            f'<span class="show">查看更多（另有 {remaining} 筆）</span>'
            '<span class="hide">收合</span></summary>'
            + listing(locations[3:]) + '</details>'
            f'<small class="print-count">另有 {remaining} 筆，完整位置請見 HTML 報表。</small>')


def html_report(data):
    found = ranked(data)
    name = escape(data["skill"])
    assessment = data["assessment"]
    level, rating = escape(assessment["level"]), escape(assessment["label"])
    out = ['<!doctype html><html lang="zh-Hant"><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           f'<title>{name} · SkillGuard 安全檢測報告</title><style>{CSS}</style>',
           '<main><header><small>SKILLGUARD　 /　 安全檢測報告</small>',
           f'<h1>{name}</h1></header><article>',
           f'<div class="verdict {level}"><em>{rating}</em>{escape(assessment["reason"])}']
    out.append('</div>')
    out.append(f'<div class="chart"><div><strong>{len(found)}</strong>偵測到的操作種類</div><div>')
    for risk, label in RISK.items():
        count = sum(x["risk"] == risk for x in found)
        width = count * 100 / max(1, len(found))
        out.append(f'<div class="bar {risk}"><em>{label}風險</em><div class="track">'
                   f'<b style="width:{width:.3f}%"></b></div><span>{count} 類</span></div>')
    out.append('</div></div>')
    items = list(findings(data))
    if items:
        out.append('<section class="risk"><h2>偵測到的操作與防護建議</h2>'
                   '<table><thead><tr><th>風險</th><th>操作</th><th>可能影響</th><th>建議做法</th></tr></thead><tbody>')
        for ref, item, _, _ in items:
            risk = item["risk"]
            out.append(f'<tr><td><em class="{risk}">{RISK[risk]}</em></td>'
                       f'<td><a href="#{ref}">{escape(item["label"])}</a></td>'
                       f'<td>{escape(item["impact"])}</td><td>{escape(item["advice"])}</td></tr>')
        out.append('</tbody></table></section>')
    for note in anomalies(data, found):
        out.append(f'<aside>{escape(note)}</aside>')
    notes = list(scan_notes(data))
    if items or notes:
        out.append('<section><h2>各項操作的檢測結果</h2>')
        if notes:
            out.append('<dl class="notes">')
            for key, value in notes:
                out.append(f'<dt>{escape(key)}</dt><dd>{escape(value)}</dd>')
            out.append('</dl>')
        for ref, item, places, runs in items:
            risk = item["risk"]
            locations = code_locations(item["locations"], places)
            out.append(f'<div class="finding {risk}" id="{ref}"><h3>{escape(item["label"])}'
                       f'<em>{RISK[risk]}風險</em></h3><dl><dt>靜態檢測</dt><dd>{locations}</dd>'
                       '<dt>沙箱實測</dt><dd>' + '<br>'.join(map(escape, runs)) + '</dd></dl>')
            out.append('</div>')
        out.append('</section>')
    out.append('<section><h2>動態檢測前的沙箱權限設定</h2><div class="settings">')
    for label, state in sandbox_settings(data):
        out.append(f'<div>{escape(label)}<span>{state}</span></div>')
    out.append('</div></section>')
    out.append(f'<footer>{FOOTER}</footer></article></main></html>')
    return "\n".join(out)
