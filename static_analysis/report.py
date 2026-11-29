"""Bilingual report rendering and safe serialization."""
import json
from pathlib import Path

def write_reports(result: dict, outdir: str | Path, languages=("zh-TW","en"), include_json=True) -> list[Path]:
    """Write JSON plus selected Markdown reports."""
    out=Path(outdir); out.mkdir(parents=True,exist_ok=True); slug=result["skill"]["name"]
    paths=[]
    if include_json:
        (out/f"{slug}_report.json").write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf-8"); paths.append(out/f"{slug}_report.json")
    for lang in languages:
        zh=lang.lower().startswith("zh")
        lines=[f"# {'SkillGuard 靜態分析報告' if zh else 'SkillGuard Static Analysis Report'}: {slug}","",f"- {'狀態' if zh else 'Status'}: `{result['status']}`",f"- {'分析模式' if zh else 'Analysis mode'}: {'僅靜態檢查；未執行樣本' if zh else 'Static inspection only; sample was not executed'}",f"- {'宣告用途' if zh else 'Declared purpose'}: {result['skill']['purpose'] or ('未提供' if zh else 'Not provided')}","",f"## {'權限' if zh else 'Permissions'}"]
        for p in result["permissions"]: lines.append(f"- **{p['permission']}** ({p['risk']}) — {p['display_name']}; {('用途關聯' if zh else 'Purpose alignment')}: {p['purpose_alignment']}; {('建議' if zh else 'Policy')}: {p['recommended_policy']}")
        lines += ["",f"## {'發現' if zh else 'Findings'}"]
        for f in result["findings"]: lines.append(f"- **{f['severity'].upper()} {f['rule_id']}** — `{f['file']}:{f['line']}` `{f['permission'] or 'no permission'}`: {f['title']}. Evidence: `{f['evidence'].replace('`', chr(39))}`")
        if not result["findings"]: lines.append("- 未發現符合目前規則的指標。" if zh else "- No indicators matched the current rules.")
        lines += ["",f"## {'盤點與限制' if zh else 'Inventory and limitations'}",f"- {'檔案數' if zh else 'Files'}: {len(result['files'])}",f"- {'相依套件弱點線上查詢' if zh else 'Online dependency vulnerability lookup'}: {result['dependency_vulnerability_check']}",f"- {'靜態分析無法證明執行期行為或保證安全。' if zh else 'Static analysis cannot prove runtime behavior or guarantee safety.'}"]
        if result["warnings"]: lines.append("- Warnings: " + "; ".join(result["warnings"]))
        path=out/f"{slug}_report_{lang}.md"; path.write_text("\n".join(lines)+"\n",encoding="utf-8"); paths.append(path)
    return paths

def write_summary(results: list[dict], outdir: str | Path) -> None:
    """Write bilingual fixture evaluation summary."""
    out=Path(outdir); out.mkdir(parents=True,exist_ok=True)
    truth={"benign":0,"malicious":0,"tp":0,"fp":0,"tn":0,"fn":0}
    for r in results:
        is_mal="malicious" in Path(r["skill"]["root"]).parts or r["status"]=="MALICIOUS_INDICATORS_DETECTED"
        detected=r["status"]!="NO_SUSPICIOUS_BEHAVIOR"
        truth["malicious" if is_mal else "benign"]+=1
        truth["tp" if is_mal and detected else "fn" if is_mal else "fp" if detected else "tn"]+=1
    prec=truth["tp"]/(truth["tp"]+truth["fp"]) if truth["tp"]+truth["fp"] else 0
    rec=truth["tp"]/(truth["tp"]+truth["fn"]) if truth["tp"]+truth["fn"] else 0
    f1=2*prec*rec/(prec+rec) if prec+rec else 0
    for lang,zh in (("zh-TW",True),("en",False)):
        title="評測摘要" if zh else "Evaluation Summary"
        text=f"# SkillGuard {title}\n\n- 樣本總數 / Samples: {len(results)}\n- 良性 / Benign: {truth['benign']}\n- 惡意或可疑 / Malicious: {truth['malicious']}\n- TP / FP / TN / FN: {truth['tp']} / {truth['fp']} / {truth['tn']} / {truth['fn']}\n- Precision: {prec:.3f}\n- Recall: {rec:.3f}\n- F1: {f1:.3f}\n\n## {'結果' if zh else 'Results'}\n\n| Skill | Status | Permissions |\n|---|---|---|\n"
        for r in results: text+=f"| {r['skill']['name']} | {r['status']} | {', '.join(p['permission'] for p in r['permissions'])} |\n"
        text+="\n## 限制 / Limitations\n\n"+("以簡單規則與語法樹進行靜態偵測；JavaScript 為 Regex；無線上 CVE 查詢、完整跨程序資料流或執行期驗證。評測分類以樣本目錄作標籤。" if zh else "Rule- and AST-based static detection; JavaScript uses regex; no online CVE lookup, complete interprocedural dataflow, or runtime verification. Sample labels use fixture directory names.")+"\n"
        (out/f"evaluation_summary_{lang}.md").write_text(text,encoding="utf-8")
