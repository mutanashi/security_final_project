"""Copy bounded, regular-file snapshots without traversing symlinks."""

import hashlib
import os
from pathlib import Path
import stat

from ..static import scanner
from ..static.scanner import hidden_code, is_skipped_dir


def snapshot_skill(source: Path, destination: Path):
    files = []
    warnings = []
    skipped = []
    count = total = 0
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def copy_tree(fd, parent, leaf, relative, depth):
        nonlocal count, total
        # The sandbox sees a read-only bind mount. Keep host directories
        # owner-writable even on interruption, without a later chmod walk.
        os.mkdir(leaf, 0o700, dir_fd=parent)
        target = os.open(leaf, directory_flags, dir_fd=parent)
        try:
            for name in sorted(os.listdir(fd)):
                path = relative / name
                if count >= scanner.LIMIT_FILES:
                    warnings.append("Snapshot file limit reached.")
                    return
                mode = os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode
                if stat.S_ISDIR(mode):
                    if depth >= scanner.LIMIT_DEPTH:
                        warnings.append(f"Snapshot depth limit reached: {path}")
                        continue
                    child = os.open(name, directory_flags, dir_fd=fd)
                    try:
                        if is_skipped_dir(name, lambda marker: regular(marker, child), keep_dependencies=True) \
                                and not hidden_code(source / path):
                            skipped.append(path.as_posix())
                            continue
                        copy_tree(child, target, name, path, depth + 1)
                    finally:
                        os.close(child)
                elif stat.S_ISREG(mode):
                    count += 1
                    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                    with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
                        info = os.fstat(stream.fileno())
                        if not stat.S_ISREG(info.st_mode):
                            raise ValueError("Snapshot source changed during copy.")
                        limit = min(scanner.LIMIT_FILE, scanner.LIMIT_TOTAL - total)
                        data = stream.read(limit + 1)
                    if len(data) > limit:
                        warnings.append(f"Snapshot size limit exceeded: {path}")
                        continue
                    create = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                    with os.fdopen(os.open(name, create, 0o400, dir_fd=target), "wb") as output:
                        output.write(data)
                    total += len(data)
                    files.append({"path": path.as_posix(), "sha256": hashlib.sha256(data).hexdigest()})
                else:
                    warnings.append(f"Skipped non-regular snapshot entry: {path}")
        finally:
            os.close(target)

    fd = os.open(source, directory_flags)
    try:
        parent = os.open(destination.parent, directory_flags)
        try:
            copy_tree(fd, parent, destination.name, Path(), 0)
        finally:
            os.close(parent)
    finally:
        os.close(fd)
    return files, list(dict.fromkeys(warnings)), skipped


def regular(name, fd):
    try:
        return stat.S_ISREG(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode)
    except OSError:
        return False
