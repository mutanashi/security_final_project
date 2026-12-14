#!/bin/sh
# Enable SkillGuard's optional fake network (advanced dynamic test) for one scan.
# SkillGuard runs this itself, after asking, around a --fake-network scan:
#   sudo tools/enable-fake-network.sh install   before the scan
#   sudo tools/enable-fake-network.sh remove    right after it, even if it failed
# Run "remove" by hand if a scan was killed before it could clean up.
#
# What it changes:
#   /usr/local/libexec/skillguard/bwrap   a root-owned copy of bubblewrap
#   /etc/apparmor.d/skillguard-bwrap       an AppArmor profile for that copy only
#
# Ubuntu blocks capabilities inside unprivileged user namespaces
# (kernel.apparmor_restrict_unprivileged_userns=1). The profile lets this one
# copy keep them, the same way Ubuntu's own flatpak profile does. SkillGuard uses
# the copy only for --fake-network runs, to route the sandbox's private network
# to its fake servers; it drops every capability before the skill starts.
# The system-wide restriction stays on. While installed, any local user can run
# the copy, which is why it is kept only for the duration of a scan.
set -eu

DEST=/usr/local/libexec/skillguard
PROFILE=/etc/apparmor.d/skillguard-bwrap

if [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo: sudo $0 ${1:-install}" >&2
    exit 1
fi
command -v apparmor_parser >/dev/null 2>&1 || { echo "apparmor_parser is missing." >&2; exit 1; }

case "${1:-install}" in
install)
    source=$(command -v bwrap) || { echo "bwrap is missing (apt install bubblewrap)." >&2; exit 1; }
    install -d -o root -g root -m 0755 "$DEST"
    install -o root -g root -m 0755 "$source" "$DEST/bwrap"
    cat > "$PROFILE" <<PROFILE_END
# SkillGuard fake-network runs: lets this copy of bubblewrap keep network
# capabilities inside its own user namespace. Remove: sudo tools/enable-fake-network.sh remove
abi <abi/4.0>,
include <tunables/global>

profile skillguard-bwrap $DEST/bwrap flags=(unconfined) {
  userns,

  include if exists <local/skillguard-bwrap>
}
PROFILE_END
    apparmor_parser -r "$PROFILE"
    echo "Installed $DEST/bwrap and loaded $PROFILE."
    echo "Check as your normal user: skillguard scan input/demo/exfil-demo --fake-network"
    ;;
remove)
    if [ -f "$PROFILE" ]; then
        apparmor_parser -R "$PROFILE" 2>/dev/null || true
        rm -f "$PROFILE"
    fi
    rm -f "$DEST/bwrap"
    rmdir "$DEST" 2>/dev/null || true
    echo "Removed the SkillGuard bubblewrap copy and its AppArmor profile."
    ;;
*)
    echo "Usage: sudo $0 [install|remove]" >&2
    exit 2
    ;;
esac
