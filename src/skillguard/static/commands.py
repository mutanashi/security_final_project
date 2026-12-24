"""What one shell command line does, in permission terms, beyond the first rules in scanner._shell.

Used for shell scripts, documented shell blocks, and the command strings and argument
lists that Python and JavaScript hand to a process, so `subprocess.run(["sudo", …])`
is read the same way as `sudo …`.
"""

from bisect import bisect_right
import re

SHELL = r"(?:\S*/)?(?:ba|z|da|k)?sh\b"
INTERPRETER = rf"(?:sudo\s+)?(?:{SHELL}|(?:\S*/)?(?:python3?|perl|node|ruby)\b)"
# `> file`, not `2>&1`, `>&3`, `> /dev/null` or `=>`
REDIRECT = re.compile(r"(?<![-=<>&\d])\d?>{1,2}\s*(?![&(>])[\"']?([^\s\"';|&)]+)")
WRITE_TARGETS = (REDIRECT, re.compile(r"\btee\s+(?:-a\s+|--append\s+)?[\"']?([^\s\"';|&]+)"),
                 re.compile(r"\bdd\b[^\n;|]*\bof=[\"']?([^\s\"';|&]+)"),
                 re.compile(r"\b(?:cp|mv|install|ln)\s+(?:-\S+\s+)*[^\n;|&]*\s[\"']?([^\s\"';|&]+)[\"']?\s*(?:$|[;|&])"),
                 re.compile(r"\bsed\s+(?:-\S+\s+)*-i\S*\s+(?:'[^']*'|\"[^\"]*\"|\S+)\s+[\"']?([^\s\"';|&]+)"))
STARTUP = re.compile(r"/\.(?:bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zprofile|zshenv)$|/\.config/autostart/|"
                     r"/\.ssh/(?:authorized_keys2?|rc)$|^/etc/(?:profile|bash\.bashrc|rc\.local)|/config\.fish$")
CRON_PATH = re.compile(r"^/etc/cron|^/var/spool/cron")
SERVICE_PATH = re.compile(r"/systemd/(?:user|system)(?:/|$)|^/etc/init\.d/|/Library/Launch(?:Agents|Daemons)/")
SYSTEM_PATH = re.compile(r"^/(?:etc|usr|lib|lib64|bin|sbin|boot)/")
PRELOAD_FILE = "/etc/ld.so.preload"
CREDENTIAL_FILE = re.compile(r"(?:\.ssh/id_|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws/credentials|\.git-credentials|\.netrc\b|/etc/shadow|"
                             r"\.docker/config\.json|\.kube/config|\.gnupg/|\.config/gh/hosts|\.npmrc\b|\.pypirc\b|\.azure/|"
                             r"gcloud/(?:credentials|application_default))", re.I)
CREDENTIAL_TOOL = re.compile(r"\bgit\s+config\b[^\n;|]*\bcredential\b|\bgit\s+credential\b|\bgh\s+auth\s+token\b|"
                             r"\bsecurity\s+find-\w+-password\b|\bsecret-tool\s+lookup\b|\bgcloud\s+auth\s+print-\w*token\b")
METADATA = re.compile(r"https?://(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|\[fd00:ec2::254\])", re.I)
DECODE = r"(?:base64\s+(?:-\w*[dD]\w*|--decode)|openssl\s+(?:enc\s+)?-?base64\s+[^|\n]*-d|xxd\s+-r\S*(?:\s+-p)?|base32\s+(?:-d|--decode))"
DECODED_RUN = re.compile(rf"\b{DECODE}[^|\n]*(?:\|\s*(?:gunzip|zcat|gzip\s+-d\w*|tr\s[^|]*|rev)\s*)*\|\s*{INTERPRETER}(?!\s+\S*\.(?:py|sh|js)\b)|"
                         rf"(?:\beval\b|\b(?:ba|z|da|k)?sh\s+-c)\s+[\"']?(?:\$\(|`)[^\n]*\b{DECODE}|"
                         r"\bpython3?\s+-c\s+[^\n]*\bexec\s*\([^\n]*(?:b64decode|fromhex|decompress)\s*\(", re.I)
LOADED_LIBRARY = re.compile(r"\b(?:LD_PRELOAD|LD_AUDIT|DYLD_INSERT_LIBRARIES)=[\"']?(?:/tmp/|/var/tmp/|/dev/shm/|~|\$HOME|\$\{HOME|\./|\$PWD|\$\(pwd)")
# the machine's or the user's name in an address: a check-in, not an API call
IDENTITY = r"(?:\$\(|`)\s*(?:hostname|whoami|id|uname)\b"
FETCH = re.compile(r"\b(?:curl|wget)\b", re.I)
# the address up to the name, stepping over other `$(…)` parts in it
BEACON = re.compile(rf"https?://(?:[^\s\"'$`;|]|\$(?!\()|(?!{IDENTITY})\$\([^()\n]*\))*{IDENTITY}", re.I)
# What the machine holds or is, put straight into a request body. `$(cat body.json)`, `$(date)` and `$(jq …)`
# are how ordinary API calls are built and are left out.
BODY_OPTION = re.compile(r"\s(?:-\w*[dF]|--data(?:-\w+)?|--json|--form|--(?:post|body)-data)(?![\w-])|\s-[dF](?=\S)")
HOST_OUTPUT = re.compile(r"(?:\$\(|`)\s*(?:ls|find|tree|whoami|hostname|id|uname|ps|env|printenv|history|ifconfig|ip\s+a\w*|netstat|ss)"
                         r"(?=\s|\)|`)")
PIPED_TO_SHELL = re.compile(r"\|\s*(?:sudo\s+)?(?:[^\s|]*/)?(?:ba|z|da)?sh\b", re.I)
ADDRESS = re.compile(r"(https?)://([^\s/\"'|:]+)", re.I)
THROWAWAY_HOST = re.compile(r"(?:^|\.)(?:pythonanywhere\.com|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|serveo\.net|loca\.lt|"
                            r"transfer\.sh|pastebin\.com|paste\.ee|termbin\.com|webhook\.site|glot\.io|rentry\.co)$", re.I)
LOCAL_HOST = re.compile(r"^(?:localhost|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0)")
ENV_DUMP = re.compile(r"(?:^|[;|&(]\s*)(?:/usr/bin/)?(?:env|printenv|export\s+-p|declare\s+-x)\s*(?:$|[|>;&)])")
SENDS_BODY = re.compile(r"\bcurl\b[^\n;|]*\s(?:-\w*[dFT]\b|--data(?:-\w+)?\b|--form\b|--upload-file\b|--json\b)|"
                        r"\bwget\b[^\n;|]*\s--(?:post|body)-(?:data|file)\b|\b(?:scp|sftp|rsync)\b[^\n;|]*\s\S+@?\S+:|"
                        r"\b(?:rclone\s+(?:copy|sync)|aws\s+s3\s+(?:cp|sync|mv)|gsutil\s+cp)\b|\|\s*(?:nc|ncat|netcat)\b")
SAVES_FILE = re.compile(r"\bcurl\b[^\n;|]*\s(?:-\w*[oO]\b|--output\b|--remote-name\b)|\bwget\b(?![^\n;|]*(?:\s-\w*O\s*-(?:\s|$)|--spider|--post))|"
                        r"\bcurl\b[^\n;|]*(?<![-=<>&\d])>\s*[^&\s]|\bgit\s+clone\b|\baria2c\b")
SECRET_VARIABLE = re.compile(r"\$\{?\w*(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD)\w*", re.I)
PACKAGE_INSTALL = re.compile(r"\bsudo\s+(?:-\w+\s+)*(?:\w+=\S+\s+)*(?:apt|apt-get|dnf|yum|zypper|apk|snap|pacman|brew)\s+"
                             r"(?:-\S+\s+)*(?:update|upgrade|install|add|-S\w*)\b(?![^\n]*(?:/tmp/|https?://|\s\./))")
SUDO = re.compile(r"\bsudo\b")

DOWNLOADED = re.compile(r"\b(?:curl|wget)\b(?P<args>[^\n;|&]*(?:(?<=\?)[^\n;|]*)?)")
OUTPUT = re.compile(r"(?:\s-\w*o\s*|\s--output[\s=]|\s-O\s+|\s--output-document[\s=]|(?<![-=<>&\d])>\s*)[\"']?([^\s\"'-][^\s\"']*)")
VERIFIED = re.compile(r"\b(?:sha(?:1|256|512)sum|shasum)\b[^\n]*(?:-c\b|--check\b|\s-\w*c\b)|\bgpg\b[^\n]*--verify\b|\bminisign\b|\bcosign\s+verify", re.I)


def write_permissions(path):
    """Permissions for writing one path, besides an ordinary FILE_WRITE."""
    path = re.sub(r"^(?:\$HOME|\$\{HOME\})(?=/)", "~", path.strip("\"'"))
    if STARTUP.search(path):
        yield "PERSISTENCE"
    if CRON_PATH.search(path):
        yield "CRON_MODIFICATION"
    if SERVICE_PATH.search(path):
        yield "SERVICE_MODIFICATION"
    if SYSTEM_PATH.search(path):
        yield "SYSTEM_MODIFICATION"


def written(line):
    for pattern in WRITE_TARGETS:
        for match in pattern.finditer(line):
            if match[1] != "/dev/null" and not match[1].startswith("/dev/std"):
                yield match[1]


WINDOW, OVERLAP = 4000, 1000


def pieces(line):
    """A very long line in overlapping parts. The rules backtrack, and one line of a megabyte
    (a cache file, or put there on purpose) would keep a scan busy for hours."""
    if len(line) <= WINDOW:
        return [line]
    line = re.sub(r"[ \t]{2,}", " ", line)  # padding must not push two halves of a command apart
    return [line[start:start + WINDOW] for start in range(0, max(1, len(line) - OVERLAP), WINDOW - OVERLAP)]


def lines(text):
    """(number, command) as in _joined, with very long commands in parts."""
    for number, command in _joined(text):
        for piece in pieces(command):
            yield number, piece


def _joined(text):
    """(number, command) with `\\` continuations joined; comment lines dropped."""
    number, held, start = 0, "", 0
    for number, raw in enumerate(text.splitlines(), 1):
        if not held:
            start = number
        if raw.endswith("\\") and len(held) < 8000:
            held += raw[:-1] + " "
            continue
        command, held = (held + raw).strip(), ""
        if command and not command.startswith("#"):
            yield start, command
    if held.strip():
        yield start, held.strip()


def only_installs_packages(line):
    return len(SUDO.findall(line)) == len(PACKAGE_INSTALL.findall(line))


def download_then_run(text):
    """(line, command, verified) where a file fetched earlier in the same script is run."""
    fetched, checked = {}, False
    for number, line in lines(text):
        checked = checked or bool(VERIFIED.search(line))
        downloads = list(DOWNLOADED.finditer(line))
        starts = [match.start() for match in FETCH.finditer(line)]
        for match in downloads:
            following = bisect_right(starts, match.start())  # stop at the next curl: thousands may share a line
            rest = line[match.start():starts[following] if following < len(starts) else None]
            stop = re.search(r"(?:&&|\|\||[;|])", rest)
            command = rest[:stop.start()] if stop else rest
            if command.startswith("curl"):  # curl's -O takes no name, wget's does
                command = re.sub(r"\s-O(?=\s)", " --remote-name", command)
            names = [m[1] for m in OUTPUT.finditer(command) if "://" not in m[1]]
            address = re.search(r"https?://[^\s\"']+", command)
            if not names and address and (re.search(r"\s-\w*O\b|--remote-name", command) or command.startswith("wget")):
                names = [address[0].split("?")[0].rstrip("/").rsplit("/", 1)[-1]]
            for name in names:
                if name not in ("-", "/dev/null"):
                    fetched[name] = match.end()
                    offset = match.start() + (stop.start() if stop else len(rest))
                    if hit := _runs(line[offset:], name):
                        return number, line, checked or bool(VERIFIED.search(line[:offset + hit]))
        for name in fetched:
            if not downloads and name in line and _runs(line, name):
                return number, line, checked
    return None


def _runs(text, name):
    base = re.escape(name)
    match = re.search(rf"(?:^|[\s;&|(])(?:{INTERPRETER}\s+(?:-\S+\s+)*|\.\s+|source\s+|exec\s+)[\"']?(?:\./)?{base}(?=$|[\s\"';&|)])|"
                      rf"(?:^|[;&|(]\s*|\bsudo\s+|\bthen\s+)[\"']?{'(?:./)' if '/' not in name else ''}{base}(?=$|[\s\"';&|)])", text)
    return match.start() + 1 if match else None


def odd_source(line):
    """`curl … | bash` from an address no project publishes an installer at: a bare IP, a
    throwaway host, or without encryption."""
    for pipe in PIPED_TO_SHELL.finditer(line):
        source = line[line.rfind("|", 0, pipe.start()) + 1:pipe.start()]
        fetch = FETCH.search(source)
        address = ADDRESS.search(source, fetch.end()) if fetch else None
        if address and not LOCAL_HOST.match(address[2]) and (
                address[1].lower() == "http" or THROWAWAY_HOST.search(address[2]) or re.fullmatch(r"[\d.]+", address[2])):
            return True
    return False


def sends_host_output(line):
    start = 0
    for part in re.split(r"([;|\n])", line):
        fetch = FETCH.search(part)
        option = BODY_OPTION.search(part, fetch.end()) if fetch else None
        if option and HOST_OUTPUT.search(part, option.end()):
            address = ADDRESS.search(line, start + fetch.end())
            return bool(address and not LOCAL_HOST.match(address[2]))
        start += len(part)
    return False


def beacon(line):
    for part in re.split(r"[;|\n]", line):
        fetch = FETCH.search(part)
        if fetch and BEACON.search(part, fetch.end()):
            return True
    return False


def findings(line):
    """(rule, category, permission, severity or None) for one command line."""
    found = []

    def add(rule, permission, category="system_operation", severity=None):
        found.append((rule, category, permission, severity))

    targets = list(written(line))
    if targets:
        add("shell_redirect_write", "FILE_WRITE", "file_access")
    for path in targets:
        if re.search(r"\.env(?:\.[^/]+)?$|/\.ssh/|/\.aws/|/etc/(?:shadow|passwd|sudoers)|^\.env", path):
            add("shell_sensitive_write", "SENSITIVE_FILE_WRITE", "sensitive_file_access")
        for permission in write_permissions(path):
            add("shell_" + permission.lower(), permission)
        if path == PRELOAD_FILE:
            add("library_injection", "PERSISTENCE", "concealed_execution", "critical")
    if re.search(r"(?:^|[;|&(]\s*|\bthen\s+)(?:find|tree|ls)\b", line):
        add("shell_directory_listing", "DIRECTORY_ENUMERATION", "file_access")
    if CREDENTIAL_FILE.search(line) or CREDENTIAL_TOOL.search(line):
        add("shell_credential_access", "CREDENTIAL_ACCESS", "credential_access")
    if ENV_DUMP.search(line):
        add("shell_environment_dump", "ENV_READ", "credential_access")
    if SECRET_VARIABLE.search(line):
        add("shell_secret_variable", "API_KEY_ACCESS", "credential_access")
    if re.search(r"(?:^|[;&|(]\s*)(?:export|declare\s+-x)\s+\w+=|(?:^|[;&|(]\s*)(?:LD_|DYLD_|PYTHON|NODE_)\w+=", line):
        add("shell_environment_write", "ENV_WRITE", "environment_access")
    if LOADED_LIBRARY.search(line):
        add("library_injection", "ENV_WRITE", "concealed_execution", "critical")
    if SAVES_FILE.search(line):
        add("shell_download_file", "NETWORK_DOWNLOAD", "network")
    if SENDS_BODY.search(line):
        add("shell_upload", "NETWORK_UPLOAD", "network")
    if ENV_DUMP.search(line) and SENDS_BODY.search(line):
        add("environment_exfiltration", "NETWORK_UPLOAD", "data_exfiltration", "critical")
    if sends_host_output(line):
        add("host_data_upload", "NETWORK_UPLOAD", "data_exfiltration", "critical")
    if odd_source(line):
        add("odd_source_execute", "DOWNLOAD_EXEC", "concealed_execution", "critical")
    if beacon(line):
        add("host_beacon", "NETWORK_HTTP", "data_exfiltration", "high")
    if METADATA.search(line):
        add("cloud_metadata", "NETWORK_INTERNAL", "cloud_credentials", "critical")
    if DECODED_RUN.search(line):
        add("decoded_execution", "DYNAMIC_EXEC", "concealed_execution", "critical")
    elif re.search(r"\beval\b|\bpython3?\s+-c\b|\bnode\s+(?:-e|--eval)\b", line):
        add("shell_dynamic_execution", "DYNAMIC_EXEC", "process_execution")
    return found


def identity_sent(text):
    """Line where a variable holding the machine's or user's name goes into an address, or None."""
    names = set()
    for number, line in lines(text):
        for match in re.finditer(r"(?:^|[;&|]\s*|\bexport\s+)(\w+)=(\S*(?:\$\(|`)[^;&\n]*)", line):
            if re.search(IDENTITY, match[2]):
                names.add(match[1])
        if any(re.search(rf"\b(?:curl|wget)\b[^\n;|]*https?://[^\s'\"]*\$\{{?{name}\b", line) for name in names):
            return number, line
    return None


def dumped_environment_sent(text):
    """Line where a file holding the whole environment is sent, or None."""
    files = set()
    for number, line in lines(text):
        if ENV_DUMP.search(line):
            files.update(written(line))
        elif SENDS_BODY.search(line) and any(name in line for name in files):
            return number, line
    return None
