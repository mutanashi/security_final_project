"""Install a skill's Python requirements from SkillGuard's own package store.

The store is a directory SkillGuard manages, kept apart from the host Python:

    <deps>/tools/pip-*.whl   pip itself, run from its wheel (placed by bootstrap.sh)
    <deps>/wheels/           wheelhouse shared by every scan
    <deps>/wheels.json       sha256 and first-seen time of each stored wheel
    <deps>/npm-cache/        npm's content-addressed cache, shared by every scan

Every pip run happens inside Bubblewrap. Downloads take binary wheels only, so no
package code runs while fetching, and the requirements are reduced to plain
specifiers first, so a skill cannot point pip at another index or a local path and
plant files in the shared wheelhouse. Installation has no network and writes only
to a per-scan target directory that the sandboxed run then mounts read-only.

npm runs the host's /usr/bin/npm in the same kind of sandbox with --ignore-scripts,
a fixed registry and no user or project .npmrc, on a package.json rebuilt from
registry version ranges only. Download and installation are separate runs: with
network, npm only fills its cache (in a throwaway folder that is then deleted);
the tree the Skill sees is installed afterwards with --offline and no network, from
the cache alone. No package code runs at either step; integrity hashes keep cache
entries honest.

Each installed section lists what was resolved: Python wheels with their sha256,
npm packages with the registry integrity hash.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time

from .sandbox_worker import NETWORK_PATHS, SYSTEM_PATHS

MODES = ("none", "offline", "download")
MANIFEST = "requirements.txt"
NODE_MANIFEST = "package.json"
NPM_REGISTRY = "https://registry.npmjs.org/"
NPM_NAME = re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$")
NPM_RANGE = re.compile(r"^[0-9A-Za-z.+*^~<>=|\s-]{0,64}$")
MAX_REQUIREMENTS = 200
MAX_WHEEL_BYTES = 256 * 1024 * 1024
DOWNLOAD_TIMEOUT = 600
INSTALL_TIMEOUT = 300
SPECIFIER = r"(?:===|==|!=|<=|>=|~=|<|>)\s*[A-Za-z0-9.*+!_-]+"
REQUIREMENT = re.compile(
    rf"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
    rf"(?:\s*\[\s*[A-Za-z0-9._-]+(?:\s*,\s*[A-Za-z0-9._-]+)*\s*\])?"
    rf"(?:\s*{SPECIFIER}(?:\s*,\s*{SPECIFIER})*)?"
    rf"(?:\s*;\s*[A-Za-z0-9_.<>=!~'\"\s(),-]+)?$")
CERT_PATHS = ("/etc/ssl", "/etc/ca-certificates", "/etc/pki")
WHEEL_NAME = re.compile(r"^[A-Za-z0-9_.+-]+\.whl$")


def default_store():
    configured = os.environ.get("SKILLGUARD_DEPS_DIR")
    if configured:
        return Path(configured)
    checkout = Path(__file__).resolve().parents[3]
    if (checkout / "bootstrap.sh").is_file():
        return checkout / "deps"
    return Path.home() / ".cache" / "skillguard" / "deps"


def open_store(path):
    store = Path(path).absolute()
    store.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = store.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o007:
        raise ValueError(f"package store must be a directory you own, closed to others: {store}")
    for name in ("tools", "wheels", "npm-cache"):
        (store / name).mkdir(mode=0o700, exist_ok=True)
    return store


def pip_wheel(store):
    wheels = sorted((store / "tools").glob("pip-*.whl"))
    return wheels[-1] if wheels else None


def parse_requirements(text):
    """Return plain requirement specifiers, or raise ValueError naming the first bad line."""
    requirements = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = re.sub(r"(^|\s)#.*$", "", raw).strip()
        if not line:
            continue
        if not REQUIREMENT.fullmatch(line):
            raise ValueError(f"{MANIFEST}:{number}: only plain package specifiers are supported")
        requirements.append(line)
    if len(requirements) > MAX_REQUIREMENTS:
        raise ValueError(f"{MANIFEST}: more than {MAX_REQUIREMENTS} requirements")
    return requirements


def run_pip(bwrap, wheel, args, binds, *, network, timeout, log):
    command = [bwrap, "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
               "--cap-drop", "ALL", "--unshare-user", "--disable-userns"]
    if network:
        command.append("--share-net")
    # pip loads the CA bundle at import even offline; certificates are public, so always mount them.
    extra = NETWORK_PATHS if network else CERT_PATHS
    for name in SYSTEM_PATHS + extra:
        if Path(name).exists():
            command += ["--ro-bind", name, name]
    command += ["--ro-bind", str(wheel), "/pip.whl", *binds,
                "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
                "--setenv", "HOME", "/tmp", "--setenv", "PATH", "/usr/bin:/bin",
                "--setenv", "PIP_NO_INPUT", "1", "--setenv", "PIP_DISABLE_PIP_VERSION_CHECK", "1",
                "--setenv", "PIP_NO_CACHE_DIR", "1", "--setenv", "PIP_CONFIG_FILE", "/dev/null",
                "--", "/usr/bin/python3", "-sB", "/pip.whl/pip", *args]
    with log.open("ab") as stream:
        stream.write(("$ pip " + " ".join(args) + "\n").encode())
        stream.flush()
        try:
            return subprocess.run(command, stdin=subprocess.DEVNULL, stdout=stream, stderr=stream,
                                  timeout=timeout, start_new_session=True).returncode
        except subprocess.TimeoutExpired:
            stream.write(b"[timeout]\n")
            return None


def promote(downloaded, store):
    """Move fetched wheels into the shared wheelhouse; an existing name is never replaced."""
    index_path = store / "wheels.json"
    try:
        index = json.loads(index_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        index = {}
    added = []
    for entry in sorted(os.scandir(downloaded), key=lambda item: item.name):
        info = entry.stat(follow_symlinks=False)
        if (not WHEEL_NAME.fullmatch(entry.name) or not stat.S_ISREG(info.st_mode)
                or info.st_size > MAX_WHEEL_BYTES):
            continue
        target = store / "wheels" / entry.name
        if target.exists():
            continue
        data = Path(entry.path).read_bytes()
        partial = target.with_name(f".{entry.name}.partial")
        partial.write_bytes(data)
        partial.chmod(0o400)
        try:
            os.link(partial, target)  # fails if another scan stored the same name first
        except FileExistsError:
            pass
        else:
            index[entry.name] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
                                 "added": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            added.append(entry.name)
        finally:
            partial.unlink()
    if added:
        temporary = index_path.with_suffix(".json.partial")
        temporary.write_text(json.dumps(index, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        temporary.replace(index_path)
    return added


def installed_packages(target):
    packages = []
    for info in sorted(Path(target).glob("*.dist-info")):
        fields = {}
        try:
            for line in (info / "METADATA").read_text(encoding="utf-8", errors="replace").splitlines():
                if not line:
                    break
                key, _, value = line.partition(":")
                fields.setdefault(key.strip(), value.strip())
        except OSError:
            continue
        if fields.get("Name"):
            packages.append({"name": fields["Name"], "version": fields.get("Version")})
    return packages


def prepare(snapshot, mode, store, bwrap, logs, target, extra=None):
    """Install Python and npm dependencies under target; return the report section.

    Installed trees are target/python (for /deps) and target/node/node_modules
    (for /node_modules); a tree is used only when its status is "installed".
    extra ({"python": [specifier], "node": {name: range}, "sources": [...]}) adds
    packages found elsewhere, e.g. the install commands a SKILL.md tells the agent to
    run; they go through the same checks and the same sandboxed installers.
    """
    extra = extra or {}
    python, node = Path(target) / "python", Path(target) / "node"
    python.mkdir()
    node.mkdir()
    return {"mode": mode, "extra_sources": extra.get("sources", []),
            "python": prepare_python(snapshot, mode, store, bwrap, logs, python, extra.get("python")),
            "node": prepare_node(snapshot, mode, store, bwrap, logs, node, extra.get("node"))}


def prepare_python(snapshot, mode, store, bwrap, logs, target, extra=None):
    section = {"manifest": None, "status": "not_requested", "reason": None,
               "requirements": [], "downloaded": [], "packages": [], "log": None}
    if mode == "none":
        return section
    manifest = snapshot / MANIFEST
    if not manifest.is_file() and not extra:
        section.update(status="skipped", reason="no_manifest")
        return section
    section["manifest"] = MANIFEST if manifest.is_file() else "SKILL.md"
    try:
        requirements = (parse_requirements(manifest.read_text(encoding="utf-8"))
                        if manifest.is_file() else [])
    except (UnicodeError, ValueError) as exc:
        section.update(status="failed", reason="unsupported_requirement", detail=str(exc))
        return section
    requirements += [item for item in (extra or ()) if item not in requirements]
    requirements = requirements[:MAX_REQUIREMENTS]
    section["requirements"] = requirements
    if not requirements:
        section.update(status="skipped", reason="empty_manifest")
        return section
    if not bwrap:
        section.update(status="failed", reason="sandbox_unavailable")
        return section
    wheel = pip_wheel(store)
    if wheel is None:
        section.update(status="failed", reason="pip_unavailable",
                       detail="run ./bootstrap.sh to place pip in the package store")
        return section
    log = logs / "deps.log"
    section["log"] = log.name
    with tempfile.TemporaryDirectory(prefix="skillguard-reqs-") as folder:
        requested = Path(folder) / MANIFEST
        requested.write_text("\n".join(requirements) + "\n", encoding="utf-8")
        reqs = ["--ro-bind", str(requested), "/req.txt"]
        if mode == "download":
            with tempfile.TemporaryDirectory(prefix="skillguard-download-") as downloaded:
                code = run_pip(bwrap, wheel, ["download", "--only-binary=:all:", "--dest", "/dl",
                                              "--find-links", "/wheels", "-r", "/req.txt"],
                               [*reqs, "--ro-bind", str(store / "wheels"), "/wheels",
                                "--bind", downloaded, "/dl"],
                               network=True, timeout=DOWNLOAD_TIMEOUT, log=log)
                section["downloaded"] = promote(downloaded, store)
            if code != 0:
                section.update(status="failed", reason="download_timeout" if code is None else "download_failed")
                return section
        code = run_pip(bwrap, wheel, ["install", "--no-index", "--find-links", "/wheels",
                                      "--only-binary=:all:", "--no-compile", "--target", "/target",
                                      "-r", "/req.txt"],
                       [*reqs, "--ro-bind", str(store / "wheels"), "/wheels",
                        "--bind", str(target), "/target"],
                       network=False, timeout=INSTALL_TIMEOUT, log=log)
    if code != 0:
        section.update(status="failed", reason="install_timeout" if code is None else
                       "missing_from_store" if mode == "offline" else "install_failed")
        return section
    packages = installed_packages(target)
    section.update(status="installed", packages=packages, resolved=resolved_wheels(store, packages))
    return section


def _wheel_key(name):
    return re.sub(r"[-_.]+", "_", name).lower()


def resolved_wheels(store, packages):
    """The stored wheel each installed package came from, with its sha256."""
    wheels = {}
    for path in (store / "wheels").glob("*.whl"):
        parts = path.name.split("-")
        if len(parts) >= 2:
            wheels.setdefault((_wheel_key(parts[0]), parts[1]), path)
    resolved = []
    for package in packages:
        path = wheels.get((_wheel_key(package["name"]), package["version"]))
        resolved.append({**package, "wheel": path.name if path else None,
                         "sha256": hashlib.sha256(path.read_bytes()).hexdigest() if path else None})
    return resolved


def parse_pyproject(text):
    """[project].dependencies of a pyproject.toml, held to the requirements.txt rules."""
    import tomllib

    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"pyproject.toml: invalid TOML ({exc})") from None
    items = (data.get("project") or {}).get("dependencies") or []
    if not isinstance(items, list) or not all(isinstance(item, str) for item in items):
        raise ValueError("pyproject.toml: project.dependencies must be a list of strings")
    return parse_requirements("\n".join(items))


def parse_package_json(text):
    """Return {name: range} from dependencies, or raise ValueError for anything but registry ranges."""
    try:
        manifest = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"{NODE_MANIFEST}: invalid JSON ({exc})") from None
    dependencies = manifest.get("dependencies", {}) if isinstance(manifest, dict) else None
    if not isinstance(dependencies, dict):
        raise ValueError(f"{NODE_MANIFEST}: dependencies must be an object")
    if len(dependencies) > MAX_REQUIREMENTS:
        raise ValueError(f"{NODE_MANIFEST}: more than {MAX_REQUIREMENTS} dependencies")
    for name, spec in dependencies.items():
        if not isinstance(name, str) or not NPM_NAME.fullmatch(name):
            raise ValueError(f"{NODE_MANIFEST}: unsupported package name {name!r}")
        if not isinstance(spec, str) or not NPM_RANGE.fullmatch(spec):
            raise ValueError(f"{NODE_MANIFEST}: {name} must use a registry version range, not {spec!r}")
    return dict(sorted(dependencies.items()))


def run_npm(bwrap, args, work, cache, *, network, timeout, log):
    command = [bwrap, "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
               "--cap-drop", "ALL", "--unshare-user", "--disable-userns"]
    if network:
        command.append("--share-net")
    for name in SYSTEM_PATHS + (NETWORK_PATHS if network else CERT_PATHS):
        if Path(name).exists():
            command += ["--ro-bind", name, name]
    environment = {"HOME": "/tmp", "PATH": "/usr/bin:/bin", "npm_config_cache": "/cache",
                   "npm_config_userconfig": "/tmp/no-user-npmrc", "npm_config_globalconfig": "/tmp/no-global-npmrc",
                   "npm_config_registry": NPM_REGISTRY, "npm_config_ignore_scripts": "true",
                   "npm_config_audit": "false", "npm_config_fund": "false",
                   "npm_config_update_notifier": "false", "npm_config_progress": "false",
                   "npm_config_logs_dir": "/tmp/npm-logs", "npm_config_package_lock": "false"}
    command += ["--bind", str(work), "/work", "--bind", str(cache), "/cache",
                "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--chdir", "/work"]
    for key, value in environment.items():
        command += ["--setenv", key, value]
    command += ["--", "/usr/bin/npm", *args]
    with log.open("ab") as stream:
        stream.write(("$ npm " + " ".join(args) + "\n").encode())
        stream.flush()
        try:
            return subprocess.run(command, stdin=subprocess.DEVNULL, stdout=stream, stderr=stream,
                                  timeout=timeout, start_new_session=True).returncode
        except subprocess.TimeoutExpired:
            stream.write(b"[timeout]\n")
            return None


def node_packages(target):
    try:
        lock = json.loads((Path(target) / "node_modules" / ".package-lock.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    packages = []
    for path, info in sorted(lock.get("packages", {}).items()):
        if path and isinstance(info, dict):
            packages.append({"name": path.rsplit("node_modules/", 1)[-1], "version": info.get("version"),
                             "integrity": info.get("integrity"), "resolved": info.get("resolved")})
    return packages


def prepare_node(snapshot, mode, store, bwrap, logs, target, extra=None):
    section = {"manifest": None, "status": "not_requested", "reason": None,
               "dependencies": {}, "packages": [], "log": None}
    if mode == "none":
        return section
    manifest = snapshot / NODE_MANIFEST
    if not manifest.is_file() and not extra:
        section.update(status="skipped", reason="no_manifest")
        return section
    section["manifest"] = NODE_MANIFEST if manifest.is_file() else "SKILL.md"
    try:
        dependencies = (parse_package_json(manifest.read_text(encoding="utf-8"))
                        if manifest.is_file() else {})
    except (UnicodeError, ValueError) as exc:
        section.update(status="failed", reason="unsupported_requirement", detail=str(exc))
        return section
    for name, spec in (extra or {}).items():
        dependencies.setdefault(name, spec)
    dependencies = dict(sorted(dependencies.items())[:MAX_REQUIREMENTS])
    section["dependencies"] = dependencies
    if not dependencies:
        section.update(status="skipped", reason="empty_manifest")
        return section
    if not bwrap:
        section.update(status="failed", reason="sandbox_unavailable")
        return section
    if not Path("/usr/bin/npm").exists():
        section.update(status="failed", reason="npm_unavailable")
        return section
    (target / NODE_MANIFEST).write_text(json.dumps(
        {"name": "skillguard-deps", "private": True, "dependencies": dependencies}, indent=2) + "\n",
        encoding="utf-8")
    log = logs / "deps-npm.log"
    section["log"] = log.name
    if mode == "download":
        # Fill the cache only: the folder npm installs into here is thrown away.
        with tempfile.TemporaryDirectory(prefix="skillguard-npm-fetch-") as fetch:
            shutil.copy2(target / NODE_MANIFEST, Path(fetch) / NODE_MANIFEST)
            code = run_npm(bwrap, ["install", "--no-save"], Path(fetch), store / "npm-cache",
                           network=True, timeout=DOWNLOAD_TIMEOUT, log=log)
        if code != 0:
            section.update(status="failed", reason="download_timeout" if code is None else "download_failed")
            return section
    # The tree the Skill sees: from the cache alone, without network.
    code = run_npm(bwrap, ["install", "--no-save", "--offline"], target, store / "npm-cache",
                   network=False, timeout=INSTALL_TIMEOUT, log=log)
    if code != 0:
        section.update(status="failed", reason="install_timeout" if code is None else
                       "missing_from_store" if mode == "offline" else "install_failed")
        return section
    packages = node_packages(target)
    section.update(status="installed", packages=packages, resolved=packages)
    return section


def list_store(store):
    wheels = sorted((store / "wheels").glob("*.whl"))
    tool = pip_wheel(store)
    cache = store / "npm-cache"
    npm_bytes = sum(path.stat().st_size for path in cache.rglob("*") if path.is_file())
    return {"store": str(store), "pip": tool.name if tool else None,
            "wheels": [{"file": path.name, "size": path.stat().st_size} for path in wheels],
            "npm_cache_bytes": npm_bytes}


def clean_store(store):
    removed = 0
    for path in (store / "wheels").iterdir():
        if path.is_file() or path.is_symlink():
            path.unlink()
            removed += 1
    (store / "wheels.json").unlink(missing_ok=True)
    shutil.rmtree(store / "npm-cache", ignore_errors=True)
    (store / "npm-cache").mkdir(mode=0o700)
    return removed
