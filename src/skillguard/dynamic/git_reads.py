"""Is a read of ~/.netrc git's (or wget's) own?

`git clone https://…` makes git's HTTPS helper look in ~/.netrc by itself; followed by the
lookup of the host this read like stolen credentials. Only that one read is set aside, and
only when the trace shows all of this:

  1. the reader is git's own helper in the read-only system folder, started by the system's git
  2. the file is ~/.netrc (every other bait file counts as before)
  3. the git command is a plain clone / ls-remote / fetch / pull of an https address, with no
     option that sets configuration or names another program
  4. nothing but git wrote a git configuration, and `git config` was not run
  5. the helper loaded and opened system files and the new repository only, and looked up and
     connected to nothing but the host in the address the command gave
  6. no other process read ~/.netrc

wget looks there too, before every request; the same holds for it, with a plain `wget <address>`
in place of 1 and 3, and it may also write what it downloads.

The environment is not recorded (it can hold real secrets), and need not be: a preloaded
library shows as an opened file, a proxy or a rewritten address as another host.
"""

import ast
import re
from urllib.parse import urlsplit

HELPERS = {"/usr/lib/git-core/git-remote-https", "/usr/lib/git-core/git-remote-http"}
GIT = {"/usr/bin/git", "/usr/lib/git-core/git"}
COMMANDS = {"clone", "ls-remote", "fetch", "pull"}
# Everything else is refused: -c, --config, --upload-pack, --template, -C, --exec-path …
PLAIN_OPTIONS = re.compile(r"-[qv1]|--(?:quiet|verbose|progress|single-branch|no-tags|tags|recursive|recurse-submodules|"
                           r"shallow-submodules|depth(?:=\d+)?|branch(?:=[\w./-]+)?|heads|ff-only|prune|bare|mirror|"
                           r"filter=[\w:]+|sparse|no-checkout)|-b")
WGET = "/usr/bin/wget"
WGET_OPTIONS = re.compile(r"-[qcNSv]+|-q?O-?|-[TtP]|-nv|-nc|--(?:quiet|no-verbose|continue|show-progress|https-only|no-clobber|"
                          r"timestamping|content-disposition|spider|(?:timeout|tries|output-document|directory-prefix|progress)(?:=\S+)?)")
SYSTEM = ("/usr/", "/lib/", "/lib64/", "/etc/", "/proc/self/", "/dev/null", "/dev/urandom")
GIT_CONFIG = re.compile(r"/\.wgetrc$|/\.gitconfig(?:\.lock)?$|/\.config/git/|/\.git/config(?:\.lock)?$|/\.git/modules/.*config$")
REPOSITORY = re.compile(r"/\.git(?:/|$)")
RESOLVER = "127.0.0.53:53"
FAKE_ANSWERS = re.compile(r"198\.1[89]\.")  # the fake network's resolver hands these out
ARGV = re.compile(r'\[((?:"(?:[^"\\]|\\.)*"(?:, )?)+)\]')


def argv(line):
    """The argument list of an execve line, or None when strace shortened it."""
    match = ARGV.search(line)
    if not match:
        return None
    try:
        return list(ast.literal_eval(f"[{match[1]}]"))
    except (SyntaxError, ValueError):
        return None


def plain_address(words):
    """The https address of a plain git command, or None."""
    if not words or len(words) < 3 or words[1] not in COMMANDS:
        return None
    addresses = []
    for word in words[2:]:
        if word.startswith("-"):
            if not PLAIN_OPTIONS.fullmatch(word):
                return None
        elif "::" in word:
            return None
        elif re.match(r"https?://", word):
            addresses.append(word)
    return addresses[0] if len(addresses) == 1 else None


def wget_address(words):
    """The one address of a plain wget command, or None (-e, -i, --config, --post-file, --use-askpass …)."""
    addresses = []
    for word in (words or [])[1:]:
        if word.startswith("-") and word != "-":
            if not WGET_OPTIONS.fullmatch(word):
                return None
        elif re.match(r"https?://", word):
            addresses.append(word)
    return addresses[0] if len(addresses) == 1 else None


def host(address):
    try:
        return (urlsplit(address).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def mark(trace_lines, events, parents, threads, netrc):
    """Set event["git_own_read"] on the reads of `netrc` that are git's own. All pids are strings."""
    def process(pid):
        seen = set()
        while pid in threads and pid in parents and pid not in seen:
            seen.add(pid)
            pid = parents[pid]
        return pid

    images, commands, reads = {}, {}, []
    config_touched = False
    for event in events:
        pid = process(str(event["pid"]))
        kind, target = event["operation"], event["target"] or ""
        if kind == "exec" and event["result"] == "success":
            words = argv(trace_lines[event["raw_lines"][0] - 1])
            images[pid], commands[pid] = target, words
            if target in GIT and (words is None or "config" in words[1:]):
                config_touched = True
        elif (event["resource_type"] == "filesystem" and event["result"] == "success"):
            if kind in ("read", "read_write") and target == netrc:
                reads.append((event, pid, images.get(pid)))
            if kind in ("write", "read_write") and GIT_CONFIG.search(target) and images.get(pid) not in GIT:
                config_touched = True
    if not reads or config_touched or any(image not in HELPERS and image != WGET for _, _, image in reads):
        return

    def own(event, pid):
        wget = images.get(pid) == WGET
        top, words = pid, None
        while (parent := process(parents.get(top, ""))) and images.get(parent) in GIT:
            top, words = parent, commands.get(parent)
        if event["operation"] != "read" or not wget and images.get(top) != "/usr/bin/git":
            return False
        wanted = host((wget_address(commands.get(pid)) if wget else plain_address(words)) or "")
        helper = commands.get(pid) or []
        if not wanted or not wget and (len(helper) != 3 or host(helper[2]) != wanted):
            return False
        started = False  # libc is loaded; whatever is preloaded is opened before it
        for other in events:
            if process(str(other["pid"])) != pid:
                continue
            target = other["target"] or ""
            if other["resource_type"] == "filesystem" and other["result"] == "success":
                system = target.startswith(SYSTEM)
                started |= system and "/libc.so" in target
                if wget and started and other["operation"] in ("write", "read_write", "delete", "chmod"):
                    continue  # its download
                if not system and not (started and (target == netrc or REPOSITORY.search(target))):
                    return False
            elif other["operation"] == "dns_query":
                name = target.lower().rstrip(".")
                if name != wanted and not name.startswith(wanted + "."):  # resolv.conf search suffix
                    return False
            elif other["operation"] == "connect" and target:
                address = target.rsplit(":", 1)[0]
                if target != RESOLVER and address != wanted and not FAKE_ANSWERS.match(target):
                    return False
        return True

    for event, pid, _ in reads:
        if own(event, pid):
            event["git_own_read"] = True
