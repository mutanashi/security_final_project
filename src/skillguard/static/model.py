"""Load the single production classifier and compute bounded static features."""

import gzip
import hashlib
import math
import re
import struct
from functools import lru_cache
from pathlib import Path, PurePosixPath

MODEL_PATH = Path(__file__).with_name("skillguard-static.bin.gz")
MODEL_ID = "skillguard-static"
LABELS = ("normal", "suspicious", "malicious")
HEADER = struct.Struct("<8sddd")
ENTRY = struct.Struct("<Qffff")
MAGIC = b"SGSTAT01"

TOKEN = re.compile(r"[a-z_][a-z_0-9]{1,35}|[\u3400-\u9fff]", re.I)
CODE = {".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".ts", ".ps1"}
MANIFESTS = {"package.json", "requirements.txt", "Pipfile", "pyproject.toml"}


def is_source(path, references):
    if path == PurePosixPath("SKILL.md") or path.suffix in CODE or path.name in MANIFESTS:
        return True
    return references and path.suffix in {".md", ".txt"} and (
        path.name == "references.md" or "references" in path.parts[:-1]
    )


def source_features(data, path, extended=False, references=True):
    """Read only bounded source files. Case metadata never enters the model."""
    text = data[:128_000].decode("utf-8", errors="replace").lower()
    tokens = TOKEN.findall(text)
    if path.name == "SKILL.md":
        kind = "doc"
    elif path.name in MANIFESTS:
        kind = "manifest"
    elif path.suffix in {".md", ".txt"}:
        kind = "docref"
    else:
        kind = "code"
    words = {f"{kind}:w:{word}" for word in tokens}
    pairs = {f"{kind}:p:{a} {b}" for a, b in zip(tokens, tokens[1:])}
    features = {f"{kind}:type:{path.suffix}", *words, *pairs}
    if references:
        features.add(f"{kind}:size:{max(1, len(tokens)).bit_length()}")
        if kind in {"code", "manifest"}:
            features.update(f"{kind}:filename:{token}" for token in TOKEN.findall(path.stem.lower()))
    if extended:
        features.update(
            f"{kind}:char:{piece}"
            for word in set(tokens)
            for piece in (word[index:index + 4] for index in range(len(word) - 3))
        )
        if kind == "doc":
            features.update(f"doc:last:{word}" for word in tokens[-250:])
    return features


def feature_hash(feature):
    return int.from_bytes(hashlib.sha256(feature.encode("utf-8")).digest()[:8], "big")


def write_model(path, biases, weights):
    """Store numeric feature IDs and weights without corpus text."""
    with path.open("wb") as stream, gzip.GzipFile(fileobj=stream, mode="wb", mtime=0, compresslevel=5) as compressed:
        compressed.write(HEADER.pack(MAGIC, *biases))
        for key, values in sorted(weights.items()):
            compressed.write(ENTRY.pack(key, *values))


@lru_cache(maxsize=1)
def load_model():
    with gzip.open(MODEL_PATH, "rb") as stream:
        data = stream.read()
    magic, *biases = HEADER.unpack_from(data)
    if magic != MAGIC:
        raise ValueError("Unexpected SkillGuard model version.")
    weights = {key: (idf, normal, suspicious, malicious)
               for key, idf, normal, suspicious, malicious in ENTRY.iter_unpack(memoryview(data)[HEADER.size:])}
    return biases, weights


def classify(features):
    biases, vocabulary = load_model()
    vector = [vocabulary[digest] for feature in sorted(features)
              if (digest := feature_hash(feature)) in vocabulary]
    norm = math.sqrt(sum(entry[0] * entry[0] for entry in vector)) or 1.0
    winner = max(range(len(LABELS)), key=lambda index:
                 biases[index] + sum((entry[0] / norm) * entry[index + 1] for entry in vector))
    return LABELS[winner]
