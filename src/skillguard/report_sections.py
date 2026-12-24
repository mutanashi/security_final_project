"""The analysis report as six sections, from the summary down to the raw evidence.

One structure for all three outputs: a list of {"id", "title", "rows"}. The menu folds the
details, the HTML page can search and filter them, and the PDF moves them to the appendix.
Findings (something to act on), candidates (not established) and evidence (what was seen) are
kept apart: a finding states the claim, its detail and the last section hold what it rests on.
"""

from pathlib import Path

from . import assessment
from . import external as external_module
from . import permission_review as review_module
from . import report_view as view

safe, _row = review_module.safe, view._row
LEVELS = ("嚴重", "高", "中")
MAX_EVENTS = 400  # per round in the appendix; the JSON report holds them all
TITLES = (("summary", "1. 摘要"), ("findings", "2. 安全發現"), ("capabilities", "3. 權限概況"),
          ("dependencies", "4. 相依與供應鏈"), ("sandbox", "5. 沙箱驗證"), ("evidence", "6. 證據附錄"))


def _finding(level, text, detail, tags=()):
    return {**_row(f"  [{LEVELS[level]}] {text}", detail, "danger" if level < 2 else "", tags), "level": level}


def _items(review):
    return review["normal"] + review["advanced"]


def _decoy_seen(found, kind):
    """(code, first record, the record or None of every round) for one kind of decoy observation."""
    records = [{b["code"]: b for b in reversed((r["report"].get("decoy") or {}).get(kind, []))} for r in found]
    for code in dict.fromkeys(code for record in records for code in record):
        hits = [record.get(code) for record in records]
        yield code, next(hit for hit in hits if hit), hits


def _decoy_tags(code, record):
    return list(record.get("owasp") or view.decoy.OWASP.get(code, [])) + list(record.get("attack_techniques", []))


def findings(review, found, verification):
    """What was established or needs a decision, most serious first."""
    from .static_explain import SUSPICION_LABELS

    rows = []
    for item in found:
        hits = view.breaches(item["report"])
        if hits:
            shown = "、".join(safe(target) for _, target in hits[:4]) + ("…" if len(hits) > 4 else "")
            rows.append(_finding(0, f"沙箱可能被突破（{item['label']}）：{len(hits)} 個沙箱外的目標操作成功：{shown}",
                                 [f"{review_module.entry(code)['label']}（{code}）：{safe(target)}" for code, target in hits]
                                 + ["", "這些目標不在沙箱掛載的範圍內（誘餌家目錄、工作區、Skill 副本、唯讀系統檔、"
                                    "loopback），照設計不可能成功。", "這表示 Skill 可能碰到了你的真資料或真網路："
                                    "請不要使用它，並保留報告資料夾回報。"]))
    for kind, level, word in (("behaviors", 0, "確認惡意"), ("suspicious", 2, "可疑行為")):
        for code, first, hits in _decoy_seen(found, kind):
            where = "、".join(r["label"] for r, hit in zip(found, hits) if hit)
            tags = _decoy_tags(code, first)
            rows.append(_finding(level, f"{word}：{first['label']}（{where}）",
                                 view._decoy_detail(code, first, found, hits, tags, kind), tags))
    for item in (verification or {}).get("violations", []):
        label = item.get("label", item["display_name"])
        done = item["succeeded"] > 0
        rows.append(_finding(1 if done else 2, f"核准範圍外：{label}，" + (
            f"成功 {item['succeeded']} 次" if done else f"嘗試 {item['attempts']} 次，都沒有成功"),
            [f"{label}（{item['permission']}）", "", "你沒有核准這一項，驗證時它仍然嘗試去做。",
             f"嘗試 {item['attempts']} 次，被擋 {item['denied']}，成功 {item['succeeded']}", "目標：",
             *(f"  {safe(target)}" for target in item["targets"])]))
    for item in _items(review):
        if item["overreach"]:
            tags = view.permission_tags(item["permission"])
            targets = list(dict.fromkeys(safe(o.get("target")) for o in item["observations"] if o.get("target")))
            rows.append(_finding(1, f"超出任務授權：{item['label']}",
                                 [f"{item['label']}（{item['permission']}）", "",
                                  f"任務授權判定：{assessment.VERDICT_LABELS[item['verdict']]}", "目標：",
                                  *(f"  {target}" for target in targets[:20]), "", *view.tag_lines(tags)], tags))
    places = {}
    for item in review["malicious_indicators"]:
        places.setdefault((item.get("rule"), item.get("file")), []).append(item)
    for (rule, file), items in places.items():
        tags = list(assessment.RULE_ASI.get(rule, ()))
        more = f"（同一檔案共 {len(items)} 處）" if len(items) > 1 else ""
        rows.append(_finding(1, f"程式碼有惡意跡象：{safe(file)}:{items[0].get('line')}  {safe(rule)}{more}",
                             [f"惡意跡象：{safe(rule)}", "位置：", *(f"  {safe(file)}:{i.get('line')}" for i in items),
                              f"相關權限：{review_module.entry(items[0].get('permission'))['label']}", "",
                              "靜態分析是比對程式碼裡的寫法，沒有實際執行；它說明「可能」，"
                              "要看沙箱各輪有沒有真的發生。", "", *view.tag_lines(tags)], tags))
    for item in review.get("suspicions") or []:
        where = f"{safe(item.get('file'))}:{item.get('line')}"
        label = SUSPICION_LABELS.get(item.get("rule"), safe(item.get("rule")))
        rows.append(_finding(2, f"可疑寫法：{where}  {label}",
                             [f"可疑之處：{label}", f"位置：{where}", f"原文：{safe(str(item.get('text')))}", "",
                              "這不代表一定是惡意，請看過原文再決定。"]))
    if review["status"] == "SUSPICIOUS" and not review["malicious_indicators"] and not review.get("suspicions"):
        rows.append(_finding(2, "統計模型懷疑它是惡意，但規則沒有找到具體跡象",
                             ["統計模型只看寫法像不像已知的惡意程式，指不出是哪一行。", "單獨出現時只建議人工複核。"]))
    return sorted(rows, key=lambda row: row["level"])


def _summary(review, static, found, external, parts, risks):
    bad = parts["conclusion"].startswith("不要")
    rows = [_row(f"  結論：{parts['conclusion']}",
                 [f"結論：{parts['conclusion']}", f"下一步：{parts['step']}", "", *(line.removeprefix("③ ") for line in parts["approval"])], "danger" if bad else "header"),
            _row(f"  下一步：{parts['step']}"), _row("  主要風險", style="header")]
    rows += [_row("  " + row["text"], style=row["style"]) for row in risks[:5]]
    if len(risks) > 5:
        rows.append(_row(f"    …另有 {len(risks) - 5} 項，見第 2 段", style="dim"))
    urgent = [item for item in (external or {}).get("items", []) if item["runs_directly"]]
    if urgent:
        rows.append(_row(f"    有 {len(view._external_groups(urgent))} 個腳本會「下載後直接執行」，內容沒檢查，見第 4 段", style="danger"))
    if not risks and not urgent:
        rows.append(_row("    這次沒有發現。這不代表安全，只表示檢查到的範圍內沒有看到。"))
    rows.append(_row("  檢查了多少", style="header"))
    files = len((static or {}).get("skill_files") or [])
    rows.append(_row(f"    靜態：讀了 {files} 個檔案" if files else "    靜態：已完成"))
    if found:
        silent = [i["label"] for i in _items(review) if i["static_locations"] and not i["observations"]]
        rows.append(_row(f"    沙箱：跑了 {len(found)} 輪（{'、'.join(r['label'] for r in found)}）"))
        if silent:
            rows.append(_row(f"    程式碼裡有、沙箱沒觸發：{'、'.join(silent)}"))
    else:
        reason = safe(str(review.get("dynamic_reason") or ""))
        rows.append(_row(f"    沙箱：沒有執行{f'（{reason}）' if reason else ''}，以上只是程式碼的靜態結果"))
    if external is not None:
        rows.append(_row(f"    沒檢查的外部內容：{external_module.counts(external) or '沒有找到'}"))
    rows += [_row("    " + line.strip()) for line in parts["unread"] if line.strip()]
    return rows


def _capabilities(review, static, found):
    items = {item["permission"]: item for item in _items(review)}
    codes = list(items) + [p["permission"] for r in found for p in r["report"].get("permissions", [])]
    labels = "".join(view._pad(r["label"], view.CELL) for r in found)
    rows = [_row(f"  {view._pad('權限', 22)}{view._pad('程式碼', 10)}{labels}{view._pad('核准', 6)}標籤", style="header")]
    for code in dict.fromkeys(codes):
        item = items.get(code, {})
        places = item.get("static_locations") or []
        per_round = [view.usage(r["report"], code) for r in found]
        if not places and not any(counts for counts, _ in per_round):
            continue
        tags = view.permission_tags(code)
        cells = "".join(view._pad(view.cell(counts), view.CELL - 1) + " " for counts, _ in per_round)
        name = review_module.entry(code)["label"] + (" 越權" if item.get("overreach") else "")
        detail = view._permission_detail(code, item, found, per_round, tags)
        if places:
            source = assessment.STATIC_SOURCE_LABELS[assessment.static_source(places)]
            detail += ["", f"程式碼位置（{source}）："]
            detail += [f"  {safe(place.get('file'))}:{place.get('line')}  {safe(place.get('rule'))}" for place in places[:30]]
            detail += [f"  …另有 {len(places) - 30} 處，見附錄"] if len(places) > 30 else []
        rows.append(_row(f"  {view._pad(name, 22)}{view._pad(f'{len(places)} 處' if places else '—', 10)}{cells}"
                         f"{view._pad('是' if item.get('granted') else '否', 6)}", detail,
                         "danger" if item.get("overreach") else "", tags))
    if len(rows) == 1:
        return [_row("  沒有偵測到權限")]
    rows.append(_row("  程式碼＝靜態看到幾處寫法，不代表真的會做。", style="dim"))
    if found:
        rows += [_row(f"  {line}", style="dim") for line in (
            "各輪的次數只算和任務有關的操作；擋＝被沙箱拒絕；⚠突破＝碰到沙箱外。",
            "假資料＝誘餌檔案或偽造的環境變數；沙箱內＝工作區、Skill 副本、假網路；",
            "系統檔＝唯讀的公開系統檔；真網路／真資料＝你開放了才會有。")]
    return rows


def _sandbox(review, found, parts):
    if not found:
        return [_row("  沒有執行沙箱，所以不知道它實際會做什麼。")] + [_row("  " + line.strip()) for line in parts["verification"]]
    rows = []
    for item in found:
        rows.append(_row(f"  {item['label']}：{item['how']}"))
        if item.get("note"):
            rows.append(_row(f"      {item['note']}", style="dim"))
    breached = [item["label"] for item in found if view.breaches(item["report"])]
    rows.append(_row(f"  沙箱完整性：{'、'.join(breached)} 可能被突破，見第 2 段" if breached else
                     "  沙箱完整性：沒有看到沙箱外的操作成功", style="danger" if breached else ""))
    if (review.get("version_binding") or {}).get("binding") == "file_hashes_matched":
        rows.append(_row("  版本一致：靜態和沙箱檢查的是同一份檔案（雜湊值相符）"))
    if review.get("unclassified"):
        rows.append(_row(f"  另有 {review['unclassified']} 個系統事件無法對應到權限，保留在 JSON 報告"))
    kinds = [(kind, entry) for kind in ("behaviors", "suspicious", "notices") for entry in _decoy_seen(found, kind)]
    if kinds:
        rows.append(_row(f"  {view._pad('蜜罐觀察', 22)}{''.join(view._pad(r['label'], view.CELL) for r in found)}標籤", style="header"))
    for kind, (code, first, hits) in kinds:
        tags = _decoy_tags(code, first)
        cells = "".join(view._pad("出現" if hit else "—", view.CELL) for hit in hits)
        rows.append(_row(f"  {view._pad(('■ ' if kind == 'behaviors' else '· ') + view._short(first['label']), 22)}{cells}",
                         view._decoy_detail(code, first, found, hits, tags, kind),
                         "danger" if kind == "behaviors" else "", tags))
    rows += [_row("  " + line.strip()) for line in parts["decoys"]]
    rows.append(_row("  核准範圍驗證", style="header"))
    rows += [_row("    " + line.removeprefix("④ 核准範圍驗證：").strip()) for line in parts["verification"]]
    return rows + [_row("    " + line.strip()) for line in parts["history"] if line.strip()]


def _folded(title, lines):
    return {**_row(f"  {title}", [title, "", *lines]), "folded": True}


def _evidence(output, slug, static, found, external):
    rows = []
    places = [f"{safe(p.get('file'))}:{p.get('line')}  {perm['permission']}  {safe(p.get('rule'))}"
              for perm in (static or {}).get("permissions", []) for p in perm.get("locations", [])]
    if places:
        rows.append(_folded(f"程式碼位置（{len(places)}）", places))
    for item in found:
        events = [(perm["permission"], o) for perm in item["report"].get("permissions", []) for o in perm["observations"]]
        lines = [f"{safe(str(o.get('evidence_id') or o.get('id') or o.get('context_id') or ''))}  {code}  "
                 f"{safe(str(o.get('operation') or ''))}  {safe(str(o.get('target') or ''))[:160]}  {safe(str(o.get('outcome') or ''))}"
                 for code, o in events[:MAX_EVENTS]]
        if len(events) > MAX_EVENTS:
            lines.append(f"…另有 {len(events) - MAX_EVENTS} 個事件，完整紀錄在 JSON 報告")
        if lines:
            rows.append(_folded(f"沙箱事件 {item['label']}（{len(events)}）", lines))
    sources = (external or {}).get("items", [])
    if sources:
        rows.append(_folded(f"所有外部來源，含待確認候選（{len(sources)}）", view._external_detail(sources)))
    folder = Path(output)
    names = sorted(p.name for p in folder.glob(f"{slug}_*") if p.is_file() and "_analysis_report" not in p.name)
    rows.append(_folded("報告檔案", [f"資料夾：{safe(str(folder))}", *(f"  {safe(name)}" for name in names)]))
    return rows


def build(output, slug, parts):
    """The six sections. parts: the conclusion and its reasons, from tui.analysis."""
    folder = Path(output)
    review = review_module.load(folder, slug)
    static = view._read(folder / f"{slug}_report.json")
    external = (view._read(folder / f"{slug}_combined_report.json") or {}).get("external_content")
    verification = view._read(folder / f"{slug}_verification_report.json")
    found = view.rounds(folder, slug)
    risks = findings(review, found, verification)
    shown = risks or [_row("  沒有發現。這不代表安全：沒觸發的行為、沒下載的外部內容都看不到。")]
    if parts["ai"]:
        shown = shown + [_row("  " + line) for line in parts["ai"] if line.strip()]
    rows = {"summary": _summary(review, static, found, external, parts, risks), "findings": shown,
            "capabilities": _capabilities(review, static, found),
            "dependencies": view.external_rows(external) or [_row("  這份報告沒有記錄，重新掃描後才會有。")],
            "sandbox": _sandbox(review, found, parts), "evidence": _evidence(folder, slug, static, found, external)}
    return [{"id": key, "title": title, "rows": rows[key]} for key, title in TITLES]


def flatten(sections):
    """The sections as one list of rows, each headed by its title."""
    rows = []
    for section in sections:
        rows += [{**_row(section["title"], style="section"), "id": section["id"]}, *section["rows"], _row("")]
    return rows[:-1]


def on_paper(rows):
    """For print: the text first, every explanation in the appendix under a number."""
    main, notes, last = [], [], False
    for row in rows:
        last = row.get("id") == "evidence" or (last and not row.get("id"))
        if row.get("detail") and not last:
            number = f"A{len(notes) + 1}"
            notes.append((number, row))
            row = {**row, "text": f"{row['text'].rstrip()}　〔{number}〕", "detail": None}
        main.append(row)
    for number, row in notes:
        main.append({**_row(f"  {number}　{row['text'].strip()}", style="header")})
        main += [_row(f"    {line}") for line in row["detail"]]
    return main
