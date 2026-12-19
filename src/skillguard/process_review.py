"""Read-only Adapter review of ambiguous JavaScript PROCESS_EXEC locations."""
import hashlib
import os
import re
import stat
from pathlib import Path

TOKEN = re.compile(rb"\b(?:exec|spawn|child_process)\b")
LIMIT = 2 * 1024 * 1024


def _read(root, relative, expected):
    # Pin each directory while traversing. Unsupported platforms retain the alert.
    parts = relative.split("/")
    if not relative.endswith(".js") or any(p in ("", ".", "..") for p in parts):
        raise ValueError("path")
    flags = os.O_NOFOLLOW | os.O_RDONLY
    fd = os.open(root, flags | os.O_DIRECTORY)
    try:
        for name in parts[:-1]:
            child = os.open(name, flags | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        with os.fdopen(os.open(parts[-1], flags | os.O_NONBLOCK, dir_fd=fd), "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise ValueError("file")
            raw = f.read(LIMIT + 1)
    finally:
        os.close(fd)
    if len(raw) > LIMIT or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("snapshot")
    return raw.decode("utf-8").replace("\r\n", "\n").encode()


def _literal_calls(parser, raw, lines):
    root = parser.parse(raw).root_node
    if root.has_error:
        return False
    offsets = set()
    rows = set()
    pending = [root]
    while pending:
        node = pending.pop()
        pending.extend(node.named_children)
        if node.type != "call_expression":
            continue
        member = node.child_by_field_name("function")
        if member is None or member.type != "member_expression":
            continue
        obj = member.child_by_field_name("object")
        prop = member.child_by_field_name("property")
        if obj and obj.type == "regex" and prop and prop.text == b"exec":
            offsets.add(prop.start_byte)
            rows.add(prop.start_point.row + 1)
    # Require a one-to-one explanation of every token, even on minified lines.
    matches = list(TOKEN.finditer(raw))
    return (bool(matches) and all(m.start() in offsets for m in matches)
            and rows == lines)


def review_process(data, source_root, snapshot):
    item = next((x for x in data["permissions"] if x["permission"] == "PROCESS_EXEC"), None)
    if not item or not item["static"] or item["observations"] or not item["locations"]:
        return
    audit = data["process_review"] = {"excluded": False, "reason": "unverified"}
    if not source_root or not data["source"]["scan"] or not snapshot:
        return
    try:
        from tree_sitter import Language, Parser
        import tree_sitter_javascript
        parser = Parser(Language(tree_sitter_javascript.language()))
        files = {x["path"]: x["sha256"] for x in snapshot}
        groups = {}
        for loc in item["locations"]:
            if loc["rule"] != "javascript_process_exec" or not loc["line"]:
                return
            groups.setdefault(loc["file"], set()).add(loc["line"])
        for filename, lines in groups.items():
            raw = _read(Path(source_root), filename, files[filename])
            if not _literal_calls(parser, raw, lines):
                return
    except (ImportError, AttributeError, TypeError, ValueError, OSError, KeyError, RuntimeError):
        return
    audit.update(excluded=True, reason="regexp_literal_exec", locations=item["locations"],
                 hashes={p: files[p] for p in groups})
    item["detected"] = False
