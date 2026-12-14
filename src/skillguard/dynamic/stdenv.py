"""SkillGuard standard environment: an optional, read-only set of common packages.

Many Skills assume packages a real agent host already has (requests, numpy,
PyYAML, ...) and never declare them, so a minimal sandbox stops them at the
first import. The standard environment is off by default. When it is on, the
same read-only tree is mounted at /opt/skillguard-std on every branch (clean
and bait alike), and the report keeps three facts apart:

    provided_by_standard_env   what SkillGuard put there (name, version, sha256)
    declared_by_skill          what the Skill's own manifests ask for
    observed_opened_from       where the module's files were actually opened from

The last is an observation of opened files, never a claim that an import
succeeded or which object the code ended up using. A Skill that ships its own
module under a standard package's name (requests.py in /skill) shows up as
opened from /skill while the standard env provides it: "same_name_shadowing".

The tree is built once with SkillGuard's own downloader (the only step that
reaches the package index) and installed offline from the wheel store; Skill
runs never install anything into it and it is mounted read-only.
"""

import hashlib
import json
import re
from pathlib import Path, PurePosixPath
import shutil
import tempfile
import time

from . import deps

MOUNT = "/opt/skillguard-std"
# What Anthropic's code-execution container also ships, and what SkillGuard
# adds on top because Skills commonly import it undeclared. Unpinned on purpose:
# the built tree's lock (stdenv.json) records the exact versions and hashes.
ANTHROPIC_CONTAINER = ("numpy", "pandas", "pillow", "openpyxl", "python-docx", "python-pptx",
                       "pypdf", "tqdm", "python-dateutil", "pytz")
SKILLGUARD_ADDITIONS = ("requests", "PyYAML", "beautifulsoup4", "lxml", "jinja2", "markdown",
                        "httpx", "pydantic", "rich", "click")
PACKAGES = ANTHROPIC_CONTAINER + SKILLGUARD_ADDITIONS
LOCK = "stdenv.json"
POINTER = "current.json"
# Where an opened module file came from, by mount point.
ROOTS = (("/skill", "skill"), ("/deps", "declared_deps"), (MOUNT, "standard_env"),
         ("/usr/local/lib", "installed_in_sandbox"), ("/home/user/.local/lib", "installed_in_sandbox"),
         ("/usr/lib/python3", "system"))


def _origin(name):
    return "anthropic_container" if name in ANTHROPIC_CONTAINER else "skillguard_addition"


def norm(name):
    return deps._wheel_key(name)


def _tree_digest(root):
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            digest.update(path.relative_to(root).as_posix().encode() + b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def _top_level(target, package):
    """Importable top-level names a dist-info declares (top_level.txt or RECORD)."""
    names = set()
    for info in target.glob("*.dist-info"):
        if norm(info.name.split("-")[0]) != norm(package):
            continue
        top = info / "top_level.txt"
        if top.is_file():
            names.update(line.strip() for line in top.read_text(encoding="utf-8").splitlines() if line.strip())
        else:
            for line in (info / "RECORD").read_text(encoding="utf-8").splitlines():
                first = PurePosixPath(line.split(",")[0]).parts
                if first and not first[0].endswith((".dist-info", ".data")) and first[0] != "..":
                    names.add(first[0].removesuffix(".py").split(".")[0])
    return sorted(name for name in names if name and not name.startswith("_"))


def build(store, bwrap, logs, download=True):
    """Download (SkillGuard's downloader only) and install offline into a new tree;
    returns the lock. The previous tree stays until this one is complete."""
    store = Path(store)
    wheel = deps.pip_wheel(store)
    if wheel is None:
        raise ValueError("pip is missing from the package store: run ./bootstrap.sh")
    if not bwrap:
        raise ValueError("bubblewrap is required to build the standard environment")
    home = store / "stdenv"
    home.mkdir(mode=0o700, exist_ok=True)
    log = Path(logs) / "stdenv.log"
    with tempfile.TemporaryDirectory(prefix=".build-", dir=home) as work:
        work = Path(work)
        requested = work / "req.txt"
        requested.write_text("\n".join(PACKAGES) + "\n", encoding="utf-8")
        reqs = ["--ro-bind", str(requested), "/req.txt"]
        downloaded = []
        if download:
            fetched = work / "dl"
            fetched.mkdir()
            code = deps.run_pip(bwrap, wheel, ["download", "--only-binary=:all:", "--dest", "/dl",
                                               "--find-links", "/wheels", "-r", "/req.txt"],
                                [*reqs, "--ro-bind", str(store / "wheels"), "/wheels",
                                 "--bind", str(fetched), "/dl"],
                                network=True, timeout=deps.DOWNLOAD_TIMEOUT, log=log)
            downloaded = deps.promote(fetched, store)
            if code != 0:
                raise ValueError(f"download failed (see {log})")
        tree = work / "tree"
        tree.mkdir()
        code = deps.run_pip(bwrap, wheel, ["install", "--no-index", "--find-links", "/wheels",
                                           "--only-binary=:all:", "--no-compile", "--target", "/target",
                                           "-r", "/req.txt"],
                            [*reqs, "--ro-bind", str(store / "wheels"), "/wheels",
                             "--bind", str(tree), "/target"],
                            network=False, timeout=deps.INSTALL_TIMEOUT * 3, log=log)
        if code != 0:
            raise ValueError(f"offline install failed (see {log})")
        shutil.rmtree(tree / "bin", ignore_errors=True)  # console scripts are not part of it
        packages = deps.resolved_wheels(store, deps.installed_packages(tree))
        requested_names = {norm(name) for name in PACKAGES}
        for package in packages:
            package["requested"] = norm(package["name"]) in requested_names
            package["origin"] = _origin(next((name for name in PACKAGES if norm(name) == norm(package["name"])),
                                             "")) if package["requested"] else "dependency"
            package["modules"] = _top_level(tree, package["name"])
        digest = _tree_digest(tree)
        final = home / f"tree-{digest[:16]}"
        lock = {"schema_version": "1.0", "mount": MOUNT, "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "tree": final.name, "tree_sha256": digest, "requested": list(PACKAGES),
                "packages": packages, "downloaded": downloaded,
                "note": "SkillGuard addition, not declared by any Skill; installed offline from the wheel store."}
        (work / LOCK).write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
        if not final.exists():
            tree.rename(final)
            shutil.copy(work / LOCK, final.parent / f"{final.name}.json")
            for path in (final, *final.rglob("*")):
                if not path.is_symlink():
                    path.chmod(0o555 if path.is_dir() else 0o444)
        pointer = home / POINTER
        partial = pointer.with_suffix(".partial")
        partial.write_text(json.dumps({"tree": final.name}) + "\n", encoding="utf-8")
        partial.replace(pointer)
    return lock


def current(store):
    """(tree path, lock) of the built standard environment, or None when not built."""
    home = Path(store) / "stdenv"
    try:
        name = json.loads((home / POINTER).read_text(encoding="utf-8"))["tree"]
        lock = json.loads((home / f"{name}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError):
        return None
    tree = home / name
    return (tree, lock) if tree.is_dir() else None


def verify_tree(tree, lock):
    """The mounted tree must still be the one the lock describes."""
    return _tree_digest(Path(tree)) == lock["tree_sha256"]


def _root(path):
    for prefix, label in ROOTS:
        if path == prefix or path.startswith(prefix + "/"):
            return prefix, label
    return None, None


def _module_name(path, prefix):
    """Top-level module a file under an import root belongs to, if it looks like one."""
    rest = PurePosixPath(path).relative_to(prefix).parts
    if prefix == "/skill":
        # a Skill's own module may sit next to its script (scripts/requests.py)
        rest = rest[1:] if len(rest) > 1 and rest[0] == "scripts" else rest
    elif prefix in ("/usr/lib/python3", "/usr/local/lib", "/home/user/.local/lib"):
        rest = [part for part in rest if part not in ("dist-packages", "site-packages")
                and not part.startswith("python3")]
    if not rest:
        return None
    first = rest[0]
    if len(rest) == 1:
        if not first.endswith((".py", ".so")):
            return None
        first = first.split(".")[0]
    return first if first.isidentifier() else None


def declared_requirements(dependencies):
    """Package names the Skill itself asks for (requirements, pyproject, SKILL.md commands)."""
    names = list((dependencies or {}).get("python", {}).get("requirements", []))
    names += [source.get("spec", "") for source in (dependencies or {}).get("extra_sources", [])
              if isinstance(source, dict) and source.get("ecosystem") == "python"]
    return [name for name in names if name]


def module_sources(observations, lock, declared):
    """Per module: provided by the standard env, declared by the Skill, and the
    roots its files were observed opened from (successful opens of .py/.so)."""
    provided = {}
    for package in (lock or {}).get("packages", []):
        for module in package.get("modules", []):
            provided[module] = package
    declared_names = {norm(re.split(r"[\s\[<>=!~;@]", item.strip(), maxsplit=1)[0])
                      for item in declared if item.strip()}
    opened = {}
    for event in observations:
        path = event.get("raw_target") or event.get("target") or ""
        if (event.get("resource_type") != "filesystem" or event.get("result") != "success"
                or not path.endswith((".py", ".so")) or "/__pycache__/" in path):
            continue
        prefix, label = _root(path)
        if prefix is None:
            continue
        module = _module_name(path, prefix)
        if module is None or (label == "skill" and module not in provided):
            continue  # the Skill's own files are only interesting when they share a name
        entry = opened.setdefault(module, {"roots": {}, "evidence_ids": []})
        entry["roots"][label] = entry["roots"].get(label, 0) + 1
        if len(entry["evidence_ids"]) < 5:
            entry["evidence_ids"].append(event.get("evidence_id"))
    modules = []
    for module in sorted(set(opened) | set(provided)):
        package = provided.get(module)
        seen = opened.get(module, {"roots": {}, "evidence_ids": []})
        if not seen["roots"] and package is None:
            continue
        if not seen["roots"] and not package.get("requested"):
            continue  # unseen transitive dependencies are noise
        roots = sorted(seen["roots"])
        modules.append({
            "module": module,
            "provided_by_standard_env": ({"package": package["name"], "version": package["version"],
                                          "sha256": package.get("sha256"), "origin": package["origin"]}
                                         if package else None),
            "declared_by_skill": bool(package and norm(package["name"]) in declared_names)
                                 or norm(module) in declared_names,
            "observed_opened_from": roots,
            "same_name_shadowing": bool(package) and "skill" in roots,
            "evidence_ids": seen["evidence_ids"],
        })
    used = [m for m in modules if "standard_env" in m["observed_opened_from"]]
    return {"mount": MOUNT if lock else None, "tree_sha256": (lock or {}).get("tree_sha256"),
            "modules": modules,
            "opened_from_standard_env": [m["module"] for m in used],
            "same_name_shadowing": [m["module"] for m in modules if m["same_name_shadowing"]],
            "note": "observed_opened_from lists where module files were opened; it does not confirm "
                    "that an import succeeded or which copy the code used."}
