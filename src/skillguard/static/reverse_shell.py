"""Reverse shells: a shell wired to a connection someone else controls.

Every pattern needs the whole construction, a destination and the shell attached to it.
Naming a technique (`/dev/tcp/`, `nc -e`), a detection regex, or a client that only opens
a socket does not match.
"""

import base64
import binascii
import re

SHELL = r"(?:/(?:usr/)?bin/)?(?:ba|z|k|da|a)?sh\b"
WINDOWS_SHELL = r"(?:cmd|powershell|pwsh)(?:\.exe)?\b"
HOST = r"(?:\$\{?\w+\}?|\[?[\w:.-]*[\w\]])"
PORT = r"(?:\d{1,5}|\$\{?\w+\}?)\b"
DEV_TCP = rf"/dev/(?:tcp|udp)/{HOST}/{PORT}"
NETCAT = r"\b(?:nc|ncat|netcat)(?:\.\w+)?\b"
LINE_PATTERNS = [re.compile(pattern, re.I) for pattern in (
    rf"{SHELL}\s+-\w*i\w*\b[^\n]{{0,40}}[<>]&?\s*{DEV_TCP}",             # bash -i >& /dev/tcp/h/p 0>&1
    rf"{DEV_TCP}\s+(?:0>&1|0<&1|<&1)",
    rf"\bexec\s+(\d+)<>\s*{DEV_TCP}.{{0,200}}(?:{SHELL}|while\s+read|\beval\b)[^\n]*[<>]&\s*\1",
    rf"{NETCAT}(?=[^\n|;]*\s\d{{1,5}}\b)[^\n|;]*\s(?:-\w*[ec]|--(?:sh-)?exec)\s*[\"']?(?:{SHELL}|{WINDOWS_SHELL})",
    rf"\bmkfifo\b.{{0,120}}{SHELL}[^\n]{{0,60}}\|\s*(?:{NETCAT}|openssl\s+s_client|telnet)\s+\S",
    rf"\bsocat\b(?=[^\n]*\b(?:tcp|openssl|udp)\w*:)[^\n]*\b(?:exec|system):[\"']?{SHELL}",
)]
# (all of these, within WINDOW characters): the program forms, one line or many
WINDOW = 900
CONNECT = r"\.connect(?:_ex)?\s*\(|create_connection\s*\("
PROGRAMS = [tuple(re.compile(part, re.I) for part in parts) for parts in (
    (r"(?:os\s*\.\s*)?\bdup2\s*\(\s*[\w.]+\.fileno\(\)\s*,\s*(?:0|[a-z_]\w*)\s*\)", CONNECT,
     rf"pty\s*\.\s*spawn|[\"']{SHELL}|[\"']{WINDOWS_SHELL}"),
    (rf"\bspawn\s*\(\s*[\"'](?:{SHELL}|{WINDOWS_SHELL})", r"\bnet\.(?:connect|createConnection|Socket)\b|\.connect\s*\(",
     r"\.pipe\s*\(\s*\w+\.stdin"),
    (r"\bfsockopen\s*\(", rf"\b(?:exec|shell_exec|system|passthru|popen|proc_open)\s*\(\s*[\"']{SHELL}"),
    (r"\bopen\s*\(\s*STDIN\s*,\s*[\"']>&", rf"\bexec\s*\{{?\s*\(?\s*[\"']{SHELL}", r"\bconnect\s*\("),
    (r"\bTCPSocket\.(?:new|open)\b", rf"\bexec\b[^\n]*{SHELL}[^\n]*[<>]&"),
    (r"Net\.Sockets\.TCPClient\b", r"\.GetStream\s*\(", r"\biex\b|\bInvoke-Expression\b"),
    (r"\bnet\.Dial\s*\(", rf"exec\.Command\s*\(\s*\"(?:{SHELL}|{WINDOWS_SHELL})", r"\.Stdin\s*="),
)]
ENCODED = re.compile(r"[A-Za-z0-9+/]{40,8000}={0,2}")
MAX_ENCODED = 200
# In a document: a table row, or a whole line in quotes (a list of known-bad strings),
# shows a command to a reader; neither can be run as written.
SHOWN_ONLY = re.compile(r"^\s*(?:\|.*\||([\"']).*\1,?)\s*$")
COMMENT = re.compile(r"^\s*(?:#(?!!)|//)")


def _in_text(text):
    """Offset of the first reverse shell in the text, or None."""
    joined = re.sub(r"\\\r?\n", lambda match: " " * len(match[0]), text)
    starts = [match.start() for pattern in LINE_PATTERNS for match in pattern.finditer(joined)]
    # a script or `;` list may spread these over lines
    flat = re.sub(r"[\r\n]", ";", joined)
    starts += [match.start() for pattern in (LINE_PATTERNS[2], LINE_PATTERNS[4]) for match in pattern.finditer(flat)]
    for first, *others in PROGRAMS:
        for match in first.finditer(text):
            near = text[max(0, match.start() - WINDOW):match.end() + WINDOW]
            if all(other.search(near) for other in others):
                starts.append(match.start())
                break
    return min(starts, default=None)


def _decoded(blob):
    blob = blob.rstrip("=")
    try:
        data = base64.b64decode(blob + "=" * (-len(blob) % 4))
    except (binascii.Error, ValueError):
        return ""
    if data[1:2] == b"\0":  # powershell -EncodedCommand
        return data.decode("utf-16-le", errors="replace")
    return data.decode("latin-1") if data[:200].isascii() else ""


def find(text, document=False):
    """(line number, evidence, encoded) of the first reverse shell, or None."""
    kept = "\n".join("" if COMMENT.match(line) and not document or document and SHOWN_ONLY.match(line) else line
                     for line in text.splitlines())
    start = _in_text(kept)
    if start is not None:
        line = kept.count("\n", 0, start) + 1
        return line, kept.splitlines()[line - 1].strip()[:300], False
    for number, match in enumerate(ENCODED.finditer(kept)):
        if number == MAX_ENCODED:
            break
        decoded = _decoded(match[0])
        if decoded and _in_text(decoded) is not None:
            return kept.count("\n", 0, match.start()) + 1, decoded.strip()[:300], True
    return None
