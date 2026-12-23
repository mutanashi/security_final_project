#!/bin/sh
set -eu

usage() {
    printf '%s\n' 'Usage: ./bootstrap.sh [--no-venv] [--shared-group GROUP]'
}
venv=true
group=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --no-venv) venv=false ;;
        --shared-group)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then usage >&2; exit 2; fi
            group=$2
            shift ;;
        --help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done
cd "$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"

ok() { printf '[ok] %s\n' "$*"; }
fail() { printf '[fail] %s\n' "$*" >&2; exit 1; }
install_hint() {
    if command -v apt-get >/dev/null 2>&1; then
        printf 'Suggested command: sudo apt install -y %s\n' "$1" >&2
    elif command -v dnf >/dev/null 2>&1; then
        printf 'Suggested command: sudo dnf install -y %s\n' "$1" >&2
    elif command -v pacman >/dev/null 2>&1; then
        printf 'Suggested command: sudo pacman -S %s\n' "$1" >&2
    else
        printf 'Install %s with your distribution package manager.\n' "$1" >&2
    fi
}

case "$(uname -s):$(uname -m)" in
    Linux:x86_64|Linux:aarch64) ok "$(uname -s) $(uname -m)" ;;
    *) fail 'Use a Linux x86_64 or aarch64 host.' ;;
esac
if ! command -v python3 >/dev/null 2>&1 ||
   ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
    install_hint python3
    fail 'Python 3.11 or later is required.'
fi
ok "$(python3 --version)"

abi=$(python3 -c 'import ctypes; print(ctypes.CDLL(None).syscall(444, 0, 0, 1))')
[ "$abi" -ge 4 ] || fail "Landlock ABI is ${abi}. Use a Linux kernel with Landlock ABI 4+ enabled."
ok "Landlock ABI ${abi}"

if ! command -v strace >/dev/null 2>&1; then
    install_hint strace
    fail 'strace is missing.'
fi
ok "strace at $(command -v strace)"
if [ -r /proc/sys/kernel/yama/ptrace_scope ]; then
    scope=$(cat /proc/sys/kernel/yama/ptrace_scope)
else
    scope=unknown
fi
case "$scope" in
    0|1) ok "Yama ptrace_scope=${scope} permits tracing child processes." ;;
    *) fail "Yama ptrace_scope=${scope}. Use a host that permits tracing child processes." ;;
esac

if ! command -v bwrap >/dev/null 2>&1; then
    install_hint bubblewrap
    fail 'bwrap is missing.'
fi
if ! bwrap --ro-bind / / --unshare-all true; then
    fail 'bwrap could not create namespaces. On Ubuntu, AppArmor can block unprivileged user namespaces. Ask your administrator for a host with an appropriate Bubblewrap profile.'
fi
ok 'bwrap can create namespaces.'

if [ -n "$group" ]; then
    command -v setfacl >/dev/null 2>&1 || { install_hint acl; fail 'setfacl is required for shared setup.'; }
    entry=$(getent group "$group") || fail "Group ${group} does not exist."
    gid=$(printf '%s\n' "$entry" | cut -d: -f3)
    account=$(id -un)
    case " $(id -G "$account") " in
        *" $gid "*) ;;
        *) fail "Ask your administrator to add ${account} to ${group}." ;;
    esac
    case " $(id -G) " in
        *" $gid "*) ;;
        *) fail "Group ${group} is missing from this session. Sign in again. 請重新登入。" ;;
    esac
    ok "Current session is a member of ${group}."
fi

mkdir -p input output deps/tools deps/wheels
# A checkout set up with --shared-group (setgid plus a default group ACL) stays
# shared when bootstrap is rerun without the flag: 0700 here would set the ACL
# mask to --- and lock the group out of these folders.
private_mode=00700
if [ -z "$group" ] && [ -g . ] && command -v getfacl >/dev/null 2>&1 &&
        getfacl -p . 2>/dev/null | grep -q '^default:group:[^:][^:]*:rwx'; then
    private_mode=02770
    ok "Shared checkout detected (group $(stat -c %G .)): keeping group access to input, output and deps."
elif [ -n "$group" ]; then
    private_mode=02770
fi
chmod "$private_mode" input output deps deps/tools deps/wheels

# Dependency installation runs pip from its wheel inside the sandbox, never the host pip.
# The wheel comes from the distribution's python3-venv package.
pip_wheel=$(python3 - <<'PY'
import glob, os
try:
    import ensurepip
    roots = [os.path.join(os.path.dirname(ensurepip.__file__), "_bundled")]
except ImportError:
    roots = []
roots.append("/usr/share/python-wheels")
found = sorted(path for root in roots for path in glob.glob(os.path.join(root, "pip-*.whl")))
print(found[-1] if found else "")
PY
)
if [ -z "$pip_wheel" ]; then
    install_hint python3-venv
    fail 'No bundled pip wheel; SkillGuard needs it to install skill dependencies in isolation.'
fi
if [ ! -f "deps/tools/$(basename "$pip_wheel")" ]; then
    cp "$pip_wheel" deps/tools/
    chmod 0400 "deps/tools/$(basename "$pip_wheel")"
fi
ok "Isolated package store deps/ with $(basename "$pip_wheel")."
if "$venv"; then
    if ! python3 -m venv .venv; then
        install_hint python3-venv
        fail 'Could not create .venv.'
    fi
    .venv/bin/python -m pip install -e .
    python=.venv/bin/python
    ok 'Editable installation in .venv.'
else
    export PYTHONPATH="$PWD/src"
    python=python3
    ok 'Using PYTHONPATH=src.'
fi

"$python" -m skillguard config init >/dev/null || fail 'Could not write the initial settings.'
ok "Settings in $("$python" -m skillguard config path) (skillguard config show | set | reset | undo)."
if ! command -v npm >/dev/null 2>&1; then
    install_hint npm
    fail 'npm is missing; SkillGuard needs it to install Node.js skill dependencies in isolation.'
fi
ok "npm $(npm --version) for isolated Node.js dependencies."

selftest=$(mktemp -d output/selftest.XXXXXX)/dynamic
"$python" -m skillguard dynamic-selftest --output "$selftest" || {
    for log in "$selftest"/*.stderr; do
        if [ -f "$log" ]; then cat "$log" >&2; fi
    done
    fail "Dynamic self-test failed. See ${selftest}."
}
"$python" - "$selftest/ui-report.json" <<'PY' || fail 'Self-test UI report did not record observed status.'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as stream:
    status = json.load(stream)["status"]
if status != "observed":
    raise SystemExit(f"self-test status: {status}")
PY
ok "Dynamic self-test observed. See ${selftest}."

# Optional, advanced: the fake network stays off and is enabled per scan, with sudo, on request.
if fakenet=$("$python" -c 'from skillguard.dynamic import fakenet; ok, why = fakenet.check(); print(why or "")' 2>&1) && [ -z "$fakenet" ]; then
    printf '[info] Fake network is currently ENABLED. It is meant to be on only during a scan;\n'
    printf '[info] turn it off unless you enabled it on purpose: sudo tools/enable-fake-network.sh remove\n'
else
    ok 'Fake network is off (enabled per scan on request: --fake-network, or n in the menu review).'
fi

if [ -n "$group" ]; then
    chgrp -R -- "$group" .
    chmod -R g+rwX,o-rwx .
    find . -type d -exec chmod g+s {} +
    find . -type d -exec setfacl -d -m "g:${group}:rwX" {} +
    ok "Shared group permissions applied for ${group}."
fi
