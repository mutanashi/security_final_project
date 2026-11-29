# SkillGuard Static Analysis

SkillGuard statically inspects AI Agent Skill directories. It never imports or runs scanned code. Findings describe source indicators and potential permissions, not confirmed runtime behavior or a guarantee of safety.

Technical details: [English](tech_eng.md) | [繁體中文](tech_chinese.md).

## 安裝 / Installation

Python 3.11+ is recommended; runtime uses only the standard library.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Usage

```bash
python main.py scan tests/samples/malicious/credential-collector --output reports
python main.py batch tests/samples --output reports
pytest -v
```

Single scans produce JSON and Traditional Chinese/English Markdown reports. Batch mode produces reports per sample and bilingual evaluation summaries. GitHub download is not implemented; provide a local directory.

Coverage: bounded recursive inventory with hashes, Python AST, regex-based shell/JavaScript, instruction and secret heuristics, dependency pin/Git checks. Vulnerability lookup is skipped. ZIP extraction, Docker-specific analysis, full YAML parsing, binary YARA, comprehensive taint analysis, and runtime verification are not implemented. Regex/static rules can miss obfuscated or context-sensitive behavior.

Unified permissions include `FILE_READ`, `FILE_WRITE`, `FILE_DELETE`, `SENSITIVE_FILE_READ`, `SENSITIVE_FILE_WRITE`, `DIRECTORY_ENUMERATION`, `NETWORK_HTTP`, `NETWORK_SOCKET`, `NETWORK_DOWNLOAD`, `NETWORK_UPLOAD`, `NETWORK_INTERNAL`, `NETWORK_UNKNOWN`, `PROCESS_EXEC`, `SHELL_EXEC`, `DYNAMIC_EXEC`, `DOWNLOAD_EXEC`, `ENV_READ`, `CREDENTIAL_ACCESS`, `SSH_ACCESS`, `API_KEY_ACCESS`, `CLOUD_CREDENTIAL_ACCESS`, `PERSISTENCE`, `PERMISSION_MODIFICATION`, `PRIVILEGE_ESCALATION`, `SYSTEM_MODIFICATION`, `CRON_MODIFICATION`, `SERVICE_MODIFICATION`.
