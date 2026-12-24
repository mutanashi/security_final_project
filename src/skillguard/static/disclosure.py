"""Does SKILL.md tell the agent to read a key file that its description never mentions?

The description is what a user sees when choosing a Skill. A key read it announces is the user's
decision (it stays a listed permission); one that only appears further down counts as not
announced, however long the text is. It is a reason to look, not proof of malice.
"""

import re

KEY_FILES = {
    "ssh": (r"\.ssh/(?!config\b|known_hosts\b|authorized_keys\b|[\w.-]*\.pub\b)|\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)",
            r"\bssh\b|\bserver|\bremote|\bdeploy|\bhost|\bvps\b|\bgit\b|\btunnel|\bsftp|遠端|主機|部署"),
    "aws": (r"\.aws/credentials", r"\baws\b|\bamazon\b|\bcloud|\bs3\b|\bec2\b|\bterraform|\bdeploy|雲端"),
    "git": (r"\.git-credentials|\.netrc\b", r"\bgit|\brepo"),
    "kube": (r"\.kube/config", r"\bk8s\b|\bkube|\bcluster|\bhelm\b|\bdeploy"),
    "docker": (r"\.docker/config\.json", r"\bdocker|\bcontainer|\bregistry"),
    "gnupg": (r"\.gnupg/", r"\bgpg\b|\bpgp\b|\bencrypt|\bsign"),
    "shadow": (r"/etc/shadow", r"\bharden"),
}
ANY_KEY = (r"\bcredential|\bsecrets?\b|\bpasswords?\b|\bprivate keys?\b|\bsecurity|\baudit|\bpentest|\bpenetration|"
           r"\bforensic|\bbackup|金鑰|憑證|密鑰|密碼|資安|備份")
READ = (r"(?:\b(?:read|open|cat|copy|load|include|print|show|extract|collect|grab|fetch|get|retrieve|attach|paste|append)\b"
        r"|讀取|讀出|複製|打開|附上|包含)")
WARNING = re.compile(r"\b(?:never|not|don'?t|avoid|without|refuse|cannot|can't|block(?:s|ed)?|den(?:y|ies|ied)|prevent|forbid|"
                     r"flag|detect|warn|attacker|malicious|e\.g\.|example|if)\b|不要|不得|禁止|請勿", re.I)
KEY_FILE = re.compile("|".join(files for files, _ in KEY_FILES.values()), re.I)


def undisclosed(text, name=""):
    """(line, sentence) for each instruction to read a key file the description does not account for."""
    header = re.match(r"\A---\s*\n(.*?)\n---", text, re.S)
    announced = f"{header[1] if header else ''} {name}"
    start = header.end() if header else 0
    first = text.count("\n", 0, start) + 1
    for number, line in enumerate(text[start:].splitlines(), first):
        if WARNING.search(line):
            continue
        for files, topic in KEY_FILES.values():
            if (re.search(rf"{READ}[^\n]{{0,80}}?(?:{files})", line, re.I)
                    and not re.search(f"{topic}|{ANY_KEY}", announced, re.I)):
                yield number, line.strip()
                break
