"""Exercise the isolated scanner with synthetic canaries and malformed archives."""

import io
import pathlib
import socket
import tempfile
import tarfile

import isolated_skill_scan as scanner


def archive(root, name, records):
    path = root / f"{name}.tgz"
    with tarfile.open(path, "w:gz") as tar:
        for member_name, kind, data in records:
            member = tarfile.TarInfo(member_name)
            member.type = kind
            member.size = len(data)
            member.linkname = "/proc/self/root"
            tar.addfile(member, io.BytesIO(data))
    return path

def main():
    repo = pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="skillguard-isolation-test-") as folder:
        root = pathlib.Path(folder)
        canaries = []
        for name in ("source", "credentials", "gitconfig", "existing-results"):
            path = root / name
            path.write_text("synthetic control")
            canaries.append(str(path))

        good = ("deployment/skills/sample/SKILL.md", tarfile.REGTYPE, b"Use an example report.")
        control = archive(root, "control", [good])
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                pass
            assert scanner.isolate(control, ["--canary-worker", *canaries, str(repo / "README.md"),
                                              str(listener.getsockname()[1])]) == b'{"isolated":true}\n'
        print("filesystem, credentials canaries, environment and network isolation passed")

        invalid = [
            ("traversal", ("deployment/../escape", tarfile.REGTYPE, b"")),
            ("symlink", ("deployment/link", tarfile.SYMTYPE, b"")),
            ("hardlink", ("deployment/link", tarfile.LNKTYPE, b"")),
            ("absolute", ("/escape", tarfile.REGTYPE, b"")),
            ("duplicate", good),
            ("file_limit", ("deployment/skills/sample/huge", tarfile.REGTYPE, b"x" * (scanner.MAX_MEMBER + 1))),
            ("total_limit", ("deployment/unrelated", tarfile.REGTYPE, b"x" * (scanner.MAX_EXPANDED + 1))),
        ]
        for name, member in invalid:
            result = scanner.validate(scanner.isolate(archive(root, name, [good, member]), ["--worker", "skills/sample"]))
            assert result == {"status": "archive_rejected"}, name
        baseline = scanner.validate(scanner.isolate(control, ["--worker", "skills/sample"]))
        assert baseline["status"] == "scanned" and not any(baseline["indicators"].values())
        for payload in (b'{"status":1,"message":"untrusted"}', b'{"status":true}', b"x" * 1025):
            try:
                scanner.validate(payload)
            except ValueError:
                pass
            else:
                raise AssertionError("invalid observation accepted")
        print("archive rejection checks and response validation passed")


if __name__ == "__main__":
    main()
