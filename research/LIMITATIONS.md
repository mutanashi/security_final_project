# Limitations and security architecture audit

| Property | Verified scope / outstanding work |
| --- | --- |
| Process-tree inheritance | A forked child inherited the parent file restriction for a new open in the controlled worker. exec, descendants beyond the probe, daemonization and namespace crossings remain open. |
| Quotas | Prior probes verified per-process CPU, virtual address space and FD limits. Aggregate CPU, memory and PID cgroup quotas are unverified. The current cgroup is not writable by researcher. |
| FD inheritance | Existing descriptors retained access after Landlock activation in the controlled probe. Worker startup descriptors and exec boundaries require separate validation. |
| IPC | Loopback TCP policies have a bounded control experiment. Brokered IPC, Unix sockets, UDP, inherited channels and third-party services are outside verified scope. |
| Observer | Fixed fixtures and Python hooks supply observed operations. A hostile workload could fabricate its own stdout, so stdout is insufficient for production attestation. Native syscall outcomes in the dependency test were captured by trusted fixture code. |
| Evidence integrity | The controller preserves authoritative input records with no model write interface. It does not authenticate arbitrary runtime logs or prevent host-local tampering. |
| Cleanup | Temporary directories and timeouts cover controlled cases. There is no demonstrated full orphan/reparented-process cleanup. |
| Installation | Dependency cases have two labeled phases using the same harmless probe. No real package install, dependency download, hook or native module build ran. |
| Policy generation | Explicit scoped fixtures verified selected allow/deny semantics. General generated policy normalization, symlink resolution and privilege boundaries have not been audited end-to-end. |
| Incomplete analysis | Without a confirmed violation, incomplete controller scans yield INCONCLUSIVE. With confirmed violations, the report retains both the violation and the incomplete flag. |

The context generator is researcher-authored. Its alternate seed/polarity tests are neither independently authored nor a guarantee of trigger disjointness. Capabilities are directly emitted by the simulator, making precision 100% by construction. Bootstrap intervals describe variation under this generator and do not capture corpus, author, model or tooling uncertainty. The static classifier reads only SKILL.md. Native dynamic tooling, real LLM trigger rates, ASR, task completion, and time/session behavior on public data remain open.
