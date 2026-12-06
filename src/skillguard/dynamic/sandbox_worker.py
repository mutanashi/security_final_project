"""Install the inner policy before replacing the trusted worker with a skill."""

import os
from pathlib import Path
import resource
import sys

SYSTEM_PATHS = ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ld.so.cache",
                "/etc/alternatives")


def main():
    sys.path.insert(0, "/runner")
    from runtime import EXECUTE, HANDLED_FS, READ_DIR, READ_FILE, RESOURCE_LIMITS, install_policy

    rules = []
    for name in SYSTEM_PATHS:
        path = Path(name)
        if path.exists():
            rights = READ_FILE | (READ_DIR | EXECUTE if path.is_dir() else 0)
            rules.append((path.resolve(), rights))
    rules.extend([
        (Path("/skill"), READ_FILE | READ_DIR),
        (Path("/workspace"), HANDLED_FS & ~EXECUTE),
    ])
    for key, limit in RESOURCE_LIMITS.values():
        resource.setrlimit(key, (limit, limit))

    resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20, 16 << 20))

    entrypoint = Path(sys.argv[1])
    command = (["/usr/bin/python3", "-EsB"] if entrypoint.suffix == ".py" else ["/bin/sh"])
    install_policy(Path("/"), None, read_files=(), allow_output=False, tree_rules=rules,
                   deny_tcp_bind=True)
    os.execv(command[0], [*command, str(entrypoint)])


if __name__ == "__main__":
    main()
