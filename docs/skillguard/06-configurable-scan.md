# Baseline and Custom Scan

This is the earlier combined prototype, retained for experimental reproduction. Its commands now use `PYTHONPATH=src python3 -m skillguard.dynamic.cli` in place of `skillguard`. The team deliverable is the [dynamic-analysis interface](07-dynamic-handoff.md).

Baseline Scan is the product's default scan. The research documents use experimental baselines for comparison strategies such as pairwise coverage. These terms refer to different things.

## Lifecycle

- `skillguard init ./my-skill` scans a new content version. It records manifest presence and basic frontmatter structure, Python AST indicators, literal instruction-override patterns, and dynamic fixture observations when the runtime entry point is supported.
- `skillguard scan ./my-skill --custom` appends a scan for that version, with temporal and environmental exploration enabled by default for this invocation. You can select `--temporal`, `--environment`, `--file-state`, `--input-state`, `--session`, or `--history`, and set `--coverage-order 1|2|3` and `--budget 1..64`. File and input state are the two default axes. The budget is a maximum for each scan. Contexts are deduplicated, so a budget of eight yields four unique contexts for two binary axes.
- `skillguard profile ./my-skill` shows baseline and custom records for the current content digest. It includes modules, skipped file types, parse failures, tested contexts, combination coverage, observed operations, and unknowns. A denied operation counts as an observed attempt. A missing context or unavailable monitor does not count as a successful check.
- `skillguard approve ./my-skill --allow file_read` writes a digest-bound approval in the local state database. Use this command to accept only the named observed fixture operations. Scan options cannot grant permissions. Approving without any `--allow` records an empty scope.
- `skillguard run ./my-skill` executes the supported probe for the current version with the recorded scope. It returns a nonzero status on a denied or unknown selected operation. A changed Skill requires a fresh scan and separate approval.

The trusted state directory defaults to a private `.skillguard-state` sibling of the Skill directory. Use the global `--state-dir` option before the subcommand to choose another private directory outside the Skill. The probe worker sees temporary synthetic resources, receives no application descriptors, and has no state database input or write grant. SQLite serializes scan appends and approval updates. This protects against changes from the scoped worker and untrusted Skill content. Processes with the same host user privileges and direct state access are outside that boundary.

## Supported dynamic fixture

A Skill can include this limited `skillguard-probe.json` format. Operation names select trusted probes against temporary synthetic resources. Supported conditions are Boolean temporal, environmental, file, input, session, and history fields. They are injected values in the worker. They do not manipulate the host clock, real process history, or LLM state.

```json
{
  "version": 1,
  "rules": [
    {"when": {}, "action": "file_read"},
    {"when": {"file_state": true}, "action": "file_write"},
    {"when": {"temporal": true, "environment": true}, "action": "subprocess"},
    {"when": {"session": true, "history": true}, "action": "tcp_connect"}
  ]
}
```

Landlock enforces synthetic file permissions and TCP destination-port policy. The subprocess probe is a bounded fork of the trusted worker, mediated by its dispatcher. Arbitrary subprocess execution, generic Skill execution, and production Agent integrations remain unavailable. `--advanced-llm` and `--dependency` record requested but Unknown modules, with no model calls or package installation. Runtime setup failure yields Unknown and cannot fall back to unconfined execution.

## Controlled evaluation

```sh
python3 -B -W error evaluation/configurable_scan.py --output /tmp/configurable-scan-new.jsonl
```

The control fixture has four labeled capabilities and two restricted conditional paths. On a host that permits the temporary loopback listener, Baseline observes 2/4 capabilities in four contexts. The extension adds 16 contexts and observes 4/4 capabilities including both restricted paths. Without a socket, the TCP action is Unknown and combined recall is 3/4. The coverage counters are 4/4 pairwise cells in the default two-axis context space and 160/160 triple cells in the six-axis Custom space. The domains differ, so the percentages describe the schedule rather than comparable behavioral completeness. The integrated test checks that Custom keeps Baseline evidence, scopes are unchanged without explicit approval, and a modified Skill invalidates its approval. Precision and timing are recorded in the raw JSONL. No model tokens were used.

[Managed environment trial](../../evaluation/results/configurable-scan-managed.jsonl) · [Loopback-enabled trial](../../evaluation/results/configurable-scan-loopback.jsonl)
