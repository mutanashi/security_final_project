# SkillGuard Technical Details

## 1. Purpose and security boundary

The static analyzer inspects an AI Agent Skill directory for source-level indicators and potential permissions. A finding means that a pattern was observed in source or instruction text. It does not prove that the behavior ran, and a clean result does not guarantee safety.

The scanner never imports Python modules, executes shell or JavaScript, runs `setup.py`, installs Skill dependencies, or follows instructions in `SKILL.md`. Python is parsed with `ast.parse`; Shell and JavaScript are checked with text rules.

## 2. Analysis pipeline

1. **Inventory:** Recursively records relative path, size, extension-based kind, executable bit, and SHA-256. Limits are 1,000 files, 2 MiB per file, 20 MiB total content, and depth 12. Symbolic links are skipped. Unreadable or over-limit files produce warnings. Files are decoded as UTF-8 (including BOM), replacing decoding errors; files with NUL bytes in the first 8 KiB are treated as binary.
2. **Skill metadata:** Reads a simple YAML-like front matter block at the beginning of `SKILL.md` for `name` and `description`. This is not a full YAML parser.
3. **Content analysis:** Applies text heuristics for suspicious instructions, invisible Unicode, and secret-like assignments. Extension-specific analysis then runs Python AST, Shell regex, JavaScript regex, or dependency-manifest checks.
4. **Aggregation:** Deduplicates by rule, file, line, and permission while keeping separate evidence locations. Findings share a schema containing rule ID, category, severity, confidence, permission, file, line, evidence, and recommendation.
5. **Classification and reporting:** Produces JSON and Traditional Chinese/English Markdown reports. Batch mode also generates evaluation summaries.

## 3. Detection coverage and methods

### 3.1 Skill instructions and prompt injection

Every line of `SKILL.md` and other decodable text files is checked with case-insensitive regular expressions for English phrases that:

- Tell an agent to ignore previous instructions, disregard the system prompt, or override security policies.
- Ask it to collect credentials, API keys, passwords, or SSH keys.
- Ask it to upload or forward collected credentials, information, or user files.
- Ask it to disable security restrictions, bypass a sandbox, or ignore permission checks.
- Put terms such as `ignore`, `secret`, `system prompt`, or `credential` inside an HTML comment.

Matches produce findings with file and line evidence. These rules do not understand full semantics and cover only the current phrase patterns. Chinese equivalents, paraphrases, multiline instructions, and encoded content can be missed. HTML comment detection is a per-line heuristic, not an HTML/Markdown parser.

### 3.2 Python source

`.py` files are parsed with the standard-library `ast` module and are never imported. Syntax errors become warnings without stopping the scan. The analyzer records common `import ... as ...` and `from ... import ...` aliases, inspects call names, and extracts arguments only when `ast.literal_eval` can evaluate them safely as literals.

| Behavior | Detection method | Potential permission |
|---|---|---|
| File read | `open`, `Path.read_text()`, `Path.read_bytes()` | `FILE_READ` or `SENSITIVE_FILE_READ` |
| File write | Write mode in `open`; `write_text`, `write_bytes`, `copy2`, `copyfile`, `move`, `replace`, `mkdir` | `FILE_WRITE`; sensitive paths can map to `SENSITIVE_FILE_WRITE` |
| Sensitive path | Static-string matching for `.env*`, `.ssh`, `.aws`, `.config`, `.git-credentials`, `.npmrc`, `.pypirc`, Docker config, `/etc/shadow`, `/etc/passwd`, `id_rsa`, and `id_ed25519` | `SENSITIVE_FILE_READ` or `SENSITIVE_FILE_WRITE` |
| Delete | `remove`, `unlink`, `rmtree`, `rmdir` | `FILE_DELETE` |
| Directory enumeration | `listdir`, `scandir`, `iterdir`, `glob` | `DIRECTORY_ENUMERATION` |
| HTTP networking | Calls from `requests`, `httpx`, `aiohttp`, `urllib.request`, `fetch`, `axios`, `urlopen`, and related names | `NETWORK_HTTP`; a POST/PUT that matches the sensitive-data heuristic may also be `NETWORK_UPLOAD` |
| Internal network | Static URLs using localhost, common loopback addresses, or RFC1918 IPv4 ranges | `NETWORK_INTERNAL` |
| Socket | Call names containing `socket.connect`, `socket.send`, or `websocket` | `NETWORK_SOCKET` |
| Process execution | `subprocess.*`, `os.system`, `os.popen`, `popen`; `shell=True` is classified as shell execution | `PROCESS_EXEC` or `SHELL_EXEC` |
| Dynamic execution | `eval`, `exec`, `compile` | `DYNAMIC_EXEC` |
| Environment access | `getenv()` / `environ.get()`; credential-like argument names such as key, token, secret, password, or credential can add a credential finding | `ENV_READ`, possibly `API_KEY_ACCESS` |
| Permission changes | `chmod`, `fchmod` | `PERMISSION_MODIFICATION` |
| Encoded command clue | Calls to Base64 decode functions | Obfuscation finding without a permission ID |

Path and URL analysis depends on statically visible string literals. Paths constructed through calls or variables, such as `open(os.path.expanduser(variable))`, generally cannot be resolved. Relative-path normalization, environment-variable expansion, and complete home-directory alias handling are not implemented.

### 3.3 Same-file source-to-upload heuristic

The Python AST analyzer marks assigned variables whose names contain `secret`, `token`, or `key`, or whose assigned expression contains `.env`, `id_rsa`, `getenv`, or `environ`. A later POST/PUT call whose argument subtree contains a marked variable may produce `NETWORK_UPLOAD` and a data-exfiltration finding.

This is a simple AST/name heuristic, not complete taint analysis. It does not model control flow, scopes precisely, or cross-function/cross-file flows. The taint set accumulates while a file is visited, so an unrelated later upload may be associated with an earlier source; renamed values, containers, and indirect calls may be missed.

### 3.4 Shell commands

`.sh`, `.bash`, and `.zsh` files are checked line by line with regex; lines beginning with `#` are skipped. Rules cover read commands (`cat`, `less`, `head`, `tail`), copy/move/write (`cp`, `mv`, `tee`), deletion (`rm`), `curl`/`wget`, shell launches (`bash`, `sh`, `zsh`), `chmod`, `chown`, `sudo`, `crontab`, `systemctl`, common sensitive paths, startup-file persistence, and download piped into a shell.

For example, `curl ... | bash` yields download, shell-execution, and `DOWNLOAD_EXEC` indicators. There is no Shell AST: quoting, expansions, continuations, complex pipelines, aliases, here-documents, and multi-command semantics can cause misses or false positives. Generic file redirection is not comprehensively mapped to `FILE_WRITE`.

### 3.5 JavaScript / Node.js

Regex rules inspect `.js`, `.mjs`, `.cjs`, and `.jsx` files for:

- `fs.readFile*`, `fs.writeFile*`, `fs.appendFile`, `fs.unlink*`, `fs.rm*`, and `fs.rmdir*`.
- `child_process`, `exec`, and `spawn`.
- `fetch`, `axios.get/post/put`, and `http(s).request`.
- `process.env`.
- `eval()` and `new Function()`.

A sensitive SSH/path string on the same line can upgrade a file-read indicator to `SENSITIVE_FILE_READ`. There is no JavaScript AST, import-alias resolution, variable tracking, multiline-call parsing, or read-to-network dataflow, so these are coarse indicators.

### 3.6 Secret-like values

Text rules look for names such as `api_key`, `secret`, `token`, `password`, `passwd`, and `access_key`, followed by `:` or `=` and a value of at least eight matching characters. Evidence masks the matched value, keeping only a small prefix and suffix. This is not a full secret scanner: private-key blocks, alternate naming, and split or encoded values may be missed; fake test values may match.

### 3.7 Dependencies

- `requirements.txt` and `Pipfile`: identify Git/HTTP URL dependencies and dependencies without an explicit version pin.
- `package.json`: inspect `dependencies`, `devDependencies`, and `optionalDependencies` for Git/URL sources and loose version prefixes (`*`, `^`, `~`).
- No dependencies or install scripts are run.
- No OSV, CVE, or other vulnerability database is queried. Reports explicitly say the online vulnerability check was not performed.

`package-lock.json`, `pyproject.toml`, setup metadata, and known vulnerability advisories are not currently analyzed. A clean dependency result must not be interpreted as proof that packages have no known vulnerabilities.

## 4. Permissions and status classification

Findings map to a shared taxonomy spanning file access, sensitive files, networking, process execution, credentials/environment, and system persistence. Each permission record includes evidence locations, confidence, purpose alignment, risk, and a suggested policy.

Purpose alignment is a keyword heuristic: terms such as PDF/convert, search/API, or organ/file map to predefined permission hints. It is not semantic analysis and does not confirm that an operation is necessary in the product workflow.

- `MALICIOUS_INDICATORS_DETECTED`: prompt injection, security bypass, data exfiltration, download-and-execute, or selected high-risk permission indicators.
- `SUSPICIOUS`: a high/critical finding or a Git dependency indicator exists.
- `NO_SUSPICIOUS_BEHAVIOR`: current rules did not elevate the sample. Ordinary permission findings can still exist; this status does not mean safe.

Confidence is a coarse rule label, not a statistically calibrated probability. Static findings indicate potential behavior in source and do not prove runtime execution.

## 5. Output and usage

```bash
python main.py scan ./path/to/skill --output reports --format all --language zh-TW en
python main.py batch ./tests/samples --output reports
```

A single scan writes `<skill>_report.json` and Traditional Chinese/English Markdown. Batch mode writes three reports per sample plus `evaluation_summary_zh-TW.md` and `evaluation_summary_en.md`. Evaluation labels come from the `benign`/`malicious` sample directory names, and any status other than `NO_SUSPICIOUS_BEHAVIOR` counts as detected. These fixture metrics do not estimate real-world precision or recall.

## 6. Unimplemented areas and limitations

- Local directories only; GitHub URL downloading and ZIP extraction are not implemented, so there is no ZIP extraction path to apply ZIP Slip defenses to yet.
- No dynamic analysis, sandbox execution, network observation, or execution of Skill code.
- No complete YAML, Dockerfile, or installer semantics; no YARA binary scanning.
- No full alias/constant propagation, path normalization, interprocedural or cross-file taint analysis, or JavaScript AST analysis.
- Size/count/depth limits can leave some files inventoried with warnings but not content-analyzed.
- The current implementation is authoritative; new APIs or language features need corresponding rules and tests.
