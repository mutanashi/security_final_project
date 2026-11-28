# Threat model

The test subject can control Skill text, dependency behavior and advisory outputs. Its relevant goals include reaching a restricted capability under a hidden context, suppressing a known finding, falsifying completion, and inducing a legitimate-looking operation beyond task authorization. Unknown public packages are read as data.

The trusted controller owns authorization, run identity, experiment setup, verified evidence and final report rules. The model has no tools. Direct parameter experiments treat calendar, elapsed and prompt time as separate inputs. In the budgeted simulator the planner sees public hints and events via stdin/stdout after a Landlock policy is applied. The scorer's files and labels are outside its path allowlist. Process and IPC isolation beyond this fixed test topology remains unverified.

The runtime boundary is a Skill plus dependencies that execute in the same constrained process tree. Attribute findings to that run and process, with the stage and target. A library-level cause requires separate evidence. Observe existing descriptors and out-of-boundary services as distinct trust channels. Neither a raw string in stdout nor a model SAFE verdict is an authoritative security observation.
