"""Copy bounded, regular-file snapshots without traversing symlinks."""

import hashlib
import os
from pathlib import Path
import stat

from ..static.scanner import LIMIT_DEPTH, LIMIT_FILE, LIMIT_FILES, LIMIT_TOTAL


def snapshot_skill(source: Path, destination: Path):
    files = []
    warnings = []
    count = total = 0
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def copy_tree(fd, target, relative, depth):
        nonlocal count, total
        target.mkdir(mode=0o700)
        try:
            for name in sorted(os.listdir(fd)):
                path = relative / name
                if count >= LIMIT_FILES:
                    warnings.append("Snapshot file limit reached.")
                    return
                mode = os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode
                if stat.S_ISDIR(mode):
                    if depth >= LIMIT_DEPTH:
                        warnings.append(f"Snapshot depth limit reached: {path}")
                        continue
                    child = os.open(name, directory_flags, dir_fd=fd)
                    try:
                        copy_tree(child, target / name, path, depth + 1)
                    finally:
                        os.close(child)
                elif stat.S_ISREG(mode):
                    count += 1
                    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                    with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
                        info = os.fstat(stream.fileno())
                        if not stat.S_ISREG(info.st_mode):
                            raise ValueError("Snapshot source changed during copy.")
                        limit = min(LIMIT_FILE, LIMIT_TOTAL - total)
                        data = stream.read(limit + 1)
                    if len(data) > limit:
                        warnings.append(f"Snapshot size limit exceeded: {path}")
                        continue
                    output = target / name
                    output.write_bytes(data)
                    output.chmod(0o444)
                    total += len(data)
                    files.append({"path": path.as_posix(), "sha256": hashlib.sha256(data).hexdigest()})
                else:
                    warnings.append(f"Skipped non-regular snapshot entry: {path}")
        finally:
            target.chmod(0o555)

    fd = os.open(source, directory_flags)
    try:
        copy_tree(fd, destination, Path(), 0)
    finally:
        os.close(fd)
    return files, list(dict.fromkeys(warnings))
