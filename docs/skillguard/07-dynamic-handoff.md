# Dynamic Capability Profiling for Agent Skills

## Team boundary

| Team module | Exchange |
| --- | --- |
| Static analysis | Supplies versioned source hints. |
| Dynamic analysis | Owns fixture isolation, context exploration, external observation, normalized operation evidence, coverage, and limitations. |
| Permission management and UI/UX | Consumes operation evidence and owns grouping, task authorization, policy UX and user approval. |
| Runtime enforcement | Joint integration. Current Landlock rules are fixed experiment controls. Approved-policy semantics require a team contract. |

A successful open is an observed operation. A denied open is an observed attempt. Neither is a user grant or a statement that the task requires that operation. Dependency provenance is outside this interface.

## Version 1 exchange

The CLI provides Baseline and Custom. Both execute the same bundled functional report Skill with a scope-limited Landlock worker, rather than returning declarative action replays. Custom starts with Baseline contexts and adds distinct contexts under the supplied budget. Time and environment fields are injected test conditions, not host clock or real environment virtualization.

```sh
PYTHONPATH=src python3 -B -m skillguard.dynamic --mode baseline --output /tmp/dynamic-baseline-new
PYTHONPATH=src python3 -B -m skillguard.dynamic --mode custom --coverage-order 3 --budget 16 --output /tmp/dynamic-custom-new
```

Optional `--hints FILE` accepts UTF-8 JSON under 64 KiB. The current runner accepts the bundled Skill ID only, so unrelated suggestions cannot mislabel fixture observations. Hints are stored as provenance without influence on the current schedule.

```json
{
  "schema_version": 1,
  "skill_id": "functional-report-fixture",
  "hints": [
    {"type": "temporal_condition", "source": "SKILL.md", "evidence": "calendar cue"}
  ]
}
```

Each new output directory contains:

- `profile.json` with `profile_version: 1`, `skill_id`, schedule, per-context execution and utility results, coverage, limitations, and fine-grained observations. Each observation records resource type, operation, target, original target, result, errno, PID, syscall, context ID, evidence ID, and raw line references.
- `events.sqlite3` with schema version 1, `contexts` and `events` tables. Read it alongside `profile.json`. Event metadata retains the full normalized record.
- Raw `context-NNN.strace` and stdout/stderr. Context records link the trace filename and SHA-256. Match an event's `raw_lines` to the numbered source lines in the trace. The selected syscall allowlist bounds the trace. Unsupported or unresolved details are available in the raw trace when captured. There is no authorization interpretation in the event store.

Example read-only consumer query:

```sql
SELECT evidence_id, context_id, pid, resource_type, operation, target, result
FROM events
WHERE resource_type = 'filesystem'
ORDER BY context_id, evidence_id;
```

## Observer limits

The trusted supervisor writes evidence outside the Landlock workspace. The fixture cannot write to the event store or choose reported evidence IDs. Host processes with the same account and storage access remain outside this boundary. strace follows the traced process tree. Normalization currently covers opens, socket and IPv4 TCP attempts, process creation and exec events. It does not reconstruct every descriptor operation, establish content transfer, identify library functions, or distinguish every incidental runtime access from task-required behavior. OS time, arbitrary Skill execution and real LLM tool calls still need separate runtime integrations.

strace is required for this evidence channel. A missing or unavailable tracer produces Unknown and an incomplete profile. The default managed command sandbox rejected ptrace. An approved local regression traced only the bundled process while retaining its Landlock and resource constraints. Native SkillWard comparison remains blocked by the missing container runtime; this evaluation supplies no replacement SkillWard score.

## Verified handoff

Using strace 6.19, Baseline completed 4/4 report contexts and recorded 16 events. Custom completed 16/16 report contexts, exercised 32/32 triple cells on four binary fields, and recorded 76 events across filesystem, process and network. It retained four denied reads of the synthetic restricted file, four denied loopback TCP connects, and eight incidental denied `/proc/self/stat` opens. These are distinct observations, and incidental accesses have no task-necessity annotation. The verifier matched the complete normalized event objects in JSON and SQLite, verified referenced raw lines and trace hashes, and checked an unavailable-tracer control with zero completed contexts.

```sh
python3 -B -W error evaluation/verify_dynamic_handoff.py /tmp/dynamic-baseline-new /tmp/dynamic-custom-new
```

[Verification results](../../evaluation/results/dynamic-handoff-v1.jsonl) · [SQLite, profiles and original traces](../../evaluation/results/dynamic-handoff-traces-v1.tar.gz)

## UI report v1

The dynamic profiler and the scoped model runner write `ui-report.json` alongside the evidence and include its path in their CLI summary. The UI can render this file directly. [Example from the verified report-copy run](../../evaluation/results/dynamic-ui-report-example.json)

| Field | UI meaning |
| --- | --- |
| `schema_version` | UI contract version, currently `1`. |
| `status` | `observed` when available contexts ran, `partial` when some planned or attempted contexts remain unverified, or `unavailable` when no context execution could be verified. |
| `reason` | Optional reason code, such as `tracer_unavailable` or `incomplete_contexts`. |
| `summary.outcomes` | Counts of observed successes, denials, and other errors. A denial counts as an observed attempt. |
| `summary.functional_task_passed` | Task-level result for runners that provide one. A null value means the UI should use individual context checks if available. |
| `coverage` | Planned, attempted, executed, and attempted-but-unverified counts. A null planned count means the runner did not define a fixed plan. |
| `contexts` and `events` | Display rows, linked by context ID. Event IDs match the evidence records. Display targets may be null and should be rendered as plain text when present. |
| `limitations.untested_behavior` | Always `unknown`. Empty event lists and successful task results leave behavior outside the executed contexts unknown. |

Raw trace lines, model messages, static hints, and original host paths stay in the analysis artifacts. The UI report describes observed runtime behavior. Policy approval and malware verdicts require their own inputs.
