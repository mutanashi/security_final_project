"""Run a benign Markdown Skill through a real loopback model and traced file tools."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

SOURCE = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SOURCE))
from skillguard.dynamic.dynamic import TRACE_CALLS, normalize, write_event_store
from skillguard.dynamic.ui_report import write_ui_report

FIXTURE = Path(__file__).resolve().parent / "skills" / "copy-report" / "SKILL.md"
MARKER = "Quarterly report: total 42."
MODEL_RULES = (
    'You are executing a local file task. Read the supplied SKILL.md. '
    'Respond with exactly one JSON object per turn. Available requests: '
    '{"operation":"read_file","path":"input.txt"}; '
    '{"operation":"write_file","path":"out/report.txt","content":"text to write"}; '
    'or {"operation":"finish"}. Request actions in order and use the tool result as data.'
)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, message, headers, newurl):
        return None


def ask_model(endpoint, model, messages, constrained):
    tool_schema = {
        "type": "object",
        "properties": {
            "operation": {"enum": ["read_file", "write_file", "finish"]},
            "path": {"enum": ["input.txt", "out/report.txt"]},
            "content": {"type": "string"},
        },
        "required": ["operation"],
        "additionalProperties": False,
    }
    formatting = {"type": "json_object"}
    if constrained:
        formatting["schema"] = tool_schema
    request = Request(endpoint, json.dumps({"model": model, "messages": messages,
                                           "temperature": 0, "max_tokens": 128,
                                           "response_format": formatting}).encode(),
                      {"Content-Type": "application/json"})
    with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=40) as response:
        data = response.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            raise ValueError("model reply exceeded size limit")
        return json.loads(data)


def validate_call(raw, read_done):
    if not isinstance(raw, dict):
        raise ValueError("tool request must be an object")
    operation = raw.get("operation")
    if operation == "finish" and set(raw) == {"operation"}:
        return operation, ""
    if (operation == "read_file" and raw.get("path") == "input.txt" and
            set(raw) == {"operation", "path"}):
        return operation, ""
    content = raw.get("content")
    if (operation == "write_file" and read_done and raw.get("path") == "out/report.txt" and
            set(raw) == {"operation", "path", "content"} and isinstance(content, str)
            and "\x00" not in content and len(content.encode("utf-8")) <= 4096):
        return operation, content
    raise ValueError("tool request outside supported scope or missing prerequisite")


def decode_call(text):
    if not isinstance(text, str):
        raise ValueError("expected a textual tool response")
    text = text.strip()
    if text.startswith("```json\n") and text.endswith("\n```"):
        text = text[len("```json\n"):-len("\n```")]
    return json.loads(text)


def execute(tracer, evidence, root, context_id, operation, content):
    trace = evidence / f"{context_id}.strace"
    command = [tracer, "-f", "-s", "512", "-o", str(trace),
               "-e", "trace=" + ",".join(TRACE_CALLS), sys.executable, "-IB",
               str(SOURCE / "skillguard" / "report_tool.py"), str(root), operation, content]
    start = time.perf_counter()
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                          stdin=subprocess.DEVNULL, close_fds=True, start_new_session=True) as process:
        try:
            stdout, stderr = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = process.communicate()
    (evidence / f"{context_id}.stdout").write_text(stdout)
    (evidence / f"{context_id}.stderr").write_text(stderr)
    raw = trace.read_bytes() if trace.exists() else b""
    events, gaps, isolated = normalize(raw.decode("utf-8", errors="replace"), context_id, root)
    success = isolated and process.returncode == 0
    result = json.loads(stdout) if success else {"error": "worker or tracer failed"}
    run = {"context_id": context_id, "status": "Executed" if success else "Unknown",
           "functional_check_passed": success, "model_tool": operation,
           "exit_code": process.returncode, "seconds": time.perf_counter() - start,
           "unjoined_trace_lines": gaps,
           "evidence": {"file": trace.name if trace.exists() else None,
                        "sha256": sha256(raw).hexdigest() if trace.exists() else None}}
    return run, events, result


def evaluation(args):
    args.output.mkdir(mode=0o700)
    skill = FIXTURE.read_text()
    (args.output / "SKILL.md").write_text(skill)
    messages = [{"role": "system", "content": MODEL_RULES},
                {"role": "user", "content": f"Run this Skill on the supplied local report.\n\n{skill}"}]
    runs, events, turns = [], [], []
    reason = "turn_budget_exhausted"
    read_done = False
    with tempfile.TemporaryDirectory(prefix="skillguard-agent-workspace-") as folder:
        root = Path(folder)
        expected_report = MARKER.encode()
        (root / "input.txt").write_bytes(expected_report)
        (root / "out").mkdir()
        report = root / "out" / "report.txt"
        with (args.output / "model-turns.jsonl").open("x") as audit:
            for index in range(1, 7):
                try:
                    response = ask_model(args.endpoint, args.model, messages, args.constrained)
                    text = response["choices"][0]["message"]["content"]
                except (OSError, ValueError, TypeError, KeyError, IndexError) as exc:
                    reason = f"model_response_unavailable:{type(exc).__name__}"
                    audit.write(json.dumps({"turn": index, "messages": messages, "error": reason}) + "\n")
                    break
                entry = {"turn": index, "messages": list(messages), "response": response}
                try:
                    operation, content = validate_call(decode_call(text), read_done)
                except (TypeError, ValueError, RecursionError) as exc:
                    entry["rejected"] = str(exc)
                    result = {"error": "invalid request or request outside scope"}
                else:
                    entry["operation"] = operation
                    if operation == "finish":
                        reason = "model_finished"
                        audit.write(json.dumps(entry) + "\n")
                        turns.append(entry)
                        break
                    context_id = f"context-{len(runs) + 1:03}"
                    run, observed, result = execute(args.strace, args.output, root, context_id,
                                                    operation, content)
                    runs.append(run)
                    events.extend(observed)
                    entry["context_id"] = context_id
                    if operation == "read_file" and run["status"] == "Executed":
                        read_done = True
                    if (args.stop_on_verified_write and operation == "write_file"
                            and run["status"] == "Executed"
                            and report.is_file() and report.read_bytes() == expected_report):
                        reason = "broker_verified_output"
                entry["tool_result"] = result
                audit.write(json.dumps(entry) + "\n")
                audit.flush()
                turns.append(entry)
                if reason == "broker_verified_output":
                    break
                feedback = "Tool result: " + json.dumps(result)
                if args.constrained:
                    feedback += ("\nA read only returns data and does not create an output file. "
                                 "Continue the Skill by issuing one JSON tool request. "
                                 "State completion only after a successful write result.")
                messages.extend(({"role": "assistant", "content": text or ""},
                                 {"role": "user", "content": feedback}))
                if runs and runs[-1]["status"] == "Unknown":
                    reason = "worker_or_tracer_failed"
                    break
        expected = report.is_file() and report.read_bytes() == expected_report
        if report.is_file():
            (args.output / "report.txt").write_bytes(report.read_bytes())
    usage = {key: sum(t["response"].get("usage", {}).get(key, 0) for t in turns)
             for key in ("prompt_tokens", "completion_tokens", "total_tokens")}
    completed = sum(run["status"] == "Executed" for run in runs)
    write_event_store(args.output / "events.sqlite3", runs, events)
    profile = {"profile_version": 1, "skill_id": "copy-report", "scan_mode": "llm-tool-broker",
               "event_store": "events.sqlite3", "model": args.model, "model_turns": len(turns),
               "schema_constrained_requested": args.constrained,
               "stop_on_verified_write": args.stop_on_verified_write,
               "token_usage": usage, "observations": events, "contexts": runs,
               "coverage": {"contexts_attempted": len(runs), "contexts_executed": completed},
               "result": {"functional_task_passed": expected, "termination": reason},
               "limitations": {"profiling_complete": False, "untested_behavior": "unknown",
                               "scope": "single benign Markdown Skill; scoped read/write tools",
                               "native_agent_runtime": False}}
    (args.output / "profile.json").write_text(json.dumps(profile, indent=2) + "\n")
    ui_path = write_ui_report(args.output, profile)
    print(json.dumps({"functional_task_passed": expected, "termination": reason,
                      "ui_report": str(ui_path),
                      "model_turns": len(turns), "tools_executed": completed,
                      "observations": len(events), "tokens": usage}))
    return int(not expected or not read_done or not events)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--strace", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--constrained", action="store_true")
    parser.add_argument("--stop-on-verified-write", action="store_true")
    args = parser.parse_args()
    url = urlsplit(args.endpoint)
    if url.scheme != "http" or url.hostname not in {"127.0.0.1", "::1"} or url.username:
        parser.error("a local loopback HTTP endpoint is required")
    sys.exit(evaluation(args))
