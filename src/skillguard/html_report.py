"""Self-contained, printable severity and evidence tables."""
from html import escape

from .user_report import EXPLAIN, verdict, RISK, ranked, sections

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
.chart{margin:22px 0}article>section td:first-child{width:9%}article>section td:nth-child(2){width:21%}
article>section td:nth-child(3){width:31%}article>section td:last-child{color:#145d54}
@media print{details:not([open]){display:none}body,main{margin:0;background:white;box-shadow:none}*{print-color-adjust:exact}article{padding:12px 0}
section{overflow:visible}tr,.chart,aside{break-inside:avoid}h2{break-after:avoid}td,th{font-size:11px;padding:6px}}
@media(max-width:680px){main{margin:0}.chart{grid-template-columns:1fr}table{min-width:700px}}
"""


def guidance(data, found, level):
    if data["recommendation"] == "do_not_use" or data["indicators"]:
        return "掃描器標記了可疑程式碼。請暫停安裝，向開發者確認用途後再重新檢查。"
    if level == "critical":
        names = "、".join(x["label"] for x in found if x["risk"] in ("critical", "high"))
        return f"這個 Skill 可能執行以下操作：{names}。建議取消安裝，改選所需權限較少的版本。"
    if level == "low":
        return "本次檢測未發現中度以上風險。只開放完成工作所需的權限。"
    if data["post"]["anomalies"]:
        return "建議先關閉網路權限。開放網路前，請向開發者確認工作結束後仍需連線的原因。"
    if found and found[0]["risk"] != "low":
        return f"請先確認「{found[0]['label']}」是否為必要功能。若不需要，請取消勾選。"
    return "檢測資料不足或仍有警告。請先查看技術檢測詳情，確認後再使用。"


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
    level, rating, _ = verdict(data, found)
    chosen = sum(x["decision"] == "needs_scope" for x in found)
    out = ['<!doctype html><html lang="zh-Hant"><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width, initial-scale=1">',
           f'<title>{name} · SkillGuard 安全檢測報告</title><style>{CSS}</style>',
           '<main><header><small>SKILLGUARD　 /　 安全檢測報告</small>',
           f'<h1>{name}</h1></header><article>',
           f'<div class="verdict {level}"><em>{rating}</em>{escape(guidance(data, found, level))}</div>']
    if data["dynamic"] != "observed" or data["gap"]:
        out.append('<aside>部分行為尚未完成測試。請暫緩使用，待檢測完成後再決定。</aside>')
    out.append(f'<div class="chart"><div><strong>{len(found)}</strong>偵測到的操作種類</div><div>')
    for risk, label in RISK.items():
        count = sum(x["risk"] == risk for x in found)
        width = count * 100 / max(1, len(found))
        out.append(f'<div class="bar {risk}"><em>{label}風險</em><div class="track">'
                   f'<b style="width:{width:.3f}%"></b></div><span>{count} 類</span></div>')
    out.append('</div></div>')
    blocks = sections(data)
    for n in (1, 3, 2, 4):
        title, headers, rows = blocks[n-1]
        if n == 1:
            title = "開放權限的影響與建議"
            headers = ("風險", "操作", "可能影響", "建議做法")
        if n == 3:
            findings = list(anomalies(data, found))
            if findings:
                out.append('<h2>測試中發現的異常行為</h2>')
                out.extend(f'<aside>{escape(note)}</aside>' for note in findings)
            out.append(f'<details><summary>我的權限選擇　·　已勾選 {chosen} 項</summary>')
            out.append(f'<p>{EXPLAIN[3]}</p>')
            if data["review_state"] == "unverified":
                out.append('<p>舊決定無法核對，請重新審查。</p>')
        if n == 2:
            out.append('<details id="technical"><summary>技術檢測詳情</summary>')
        out.append('<section>')
        if n != 3:
            out.append(f'<h2>{title}</h2>')
        if n in (2, 4):
            out.append(f'<p>{EXPLAIN[n]}</p>')
        if rows:
            out.append('<table><thead><tr>' + ''.join(f'<th>{h}</th>' for h in headers) + '</tr></thead><tbody>')
            seen = set()
            for idx, row in enumerate(rows):
                cells = [escape(value) for value in row]
                anchor = ''
                if n == 1:
                    risk = found[idx]["risk"]
                    ref = cells.pop(0)
                    cells[0] = f'<em class="{risk}">{cells[0]}</em>'
                    cells[1] = f'<a href="#{ref}">{cells[1]}</a>'
                if n == 2 and cells[0] not in seen:
                    seen.add(cells[0])
                    anchor = f' id="{cells[0]}"'
                out.append(f'<tr{anchor}>' + ''.join(f'<td>{v}</td>' for v in cells) + '</tr>')
            out.append('</tbody></table>')
        else:
            out.append('無可列出的紀錄。')
        out.append('</section>')
        if n in (3, 4):
            out.append('</details>')
    out.append('<footer>SkillGuard　 · 　權限風險評估</footer></article></main></html>')
    return "\n".join(out)
