# Dynamic Capability Profiling for Agent Skills

The primary question is whether a limited execution budget can expose capabilities that a normal run would miss. Authorization, analysis integrity, and enforcement support the answer. Dependency provenance remains outside the study.

## Discovery at a fixed budget

A new, preselected generator seed (700321) produced 240 cases over seven binary context dimensions. Three schedule repetitions per case share the case-level truth for resampling. The comparison used 16 contexts per multi-run arm and held the worker/observer constant. The three-way array covers every value combination for every triple of axes in 16 contexts. Greedy coverage chooses the next context by uncovered triples. The adaptive variant uses proximity to a previously observed partial capability to break coverage ties. The adaptive signal is present only on the fixture types that emit it.

| Strategy | Capability recall | Restricted paths discovered | Harness time |
| --- | ---: | ---: | ---: |
| Pairwise, extended with a complementary array | 98.59% | 456/480 | 3.74 s |
| Fixed three-way array | 99.06% | 465/480 | 3.53 s |
| Greedy uncovered triples | 98.02% | 456/480 | 5.22 s |
| Adaptive uncovered triples | 97.71% | 452/480 | 13.07 s |

Each row used 11,520 symbolic executions and no model tokens. Precision is structural in this simulator because the worker emits canonical operations. The fixed three-way gain over extended pairwise in mean case recall was +0.56 percentage points (paired 95% case-cluster bootstrap interval −0.28 to +1.46). Adaptive minus greedy was −0.28 pp (−0.60 to approximately 0.00). No positive adaptive advantage was observed. Direct enumeration confirmed that the 16-row pairwise foldover, the fixed three-way array, and the adaptive schedule each covered 100% of triple value combinations. Their discovery differences arise on higher-order branches. All 18 extra capabilities that the fixed three-way array missed involved four-way conditions. This separates a combination-coverage certificate from behavioral completeness. These are new draws from the same in-house generator; they have not been validated on independently authored Skills.

The prior eight-context pairwise comparison and its negative results remain frozen. Its cue-guided array offset did not establish an advantage over the unshifted array. No hyperparameter was fitted to the new cohort. [Higher-order raw traces](../evaluation/results/context-higher-order.jsonl.gz) · [Discovery curves and intervals](../evaluation/results/context-higher-order-statistics.json)

## Observed, required, and safe to activate

The controller in the policy experiment receives a separate read-capability contract. The contract declares two reads required and a third optional. The profiler supplies only observations. The generated read allowlist is the intersection of observed, task-required and authorized reads. Missing required reads block activation and the trial records unprofiled contexts. This requires a trusted task declaration; raw observations cannot establish necessity.

- One context left a required read unobserved and the candidate was withheld.
- Two contexts recovered both required reads. The candidate completed the detailed task under Landlock. A held-out context attempted two unapproved reads and both were denied.
- Adding diagnostics observed an authorized optional read and an unauthorized read. Neither was granted. The allow-all-observed control granted the restricted read. The tested scoped policy had no output-write or TCP-connect grant.

This is a controlled read-policy experiment. Its unprofiled-context list relies on a finite fixture inventory. For unknown Skills, report the tested budget and contexts, coverage of the selected combinations, observed capabilities, known missing authorization requirements, and unknown residual behavior. Additional task branches outside the declared contract may fail under the candidate policy. [Policy and enforcement events](../evaluation/results/profile-policy-regression.jsonl)

## Worker descriptor boundary

The runtime launcher now explicitly closes application descriptors on exec and redirects the worker's input to EOF. Captured stdout and the caller's diagnostic stderr remain intentional channels. The regression passed a deliberately inheritable restricted descriptor and a deliberately inheritable benign descriptor in the parent. Neither reached the worker. The worker could open the authorized input after policy installation and return evidence over stdout. A forked child could read approved input and was denied a new restricted open. The previous already-opened-descriptor result remains valid. The test covers this launch path and does not establish a Landlock vulnerability or prove closure of every IPC channel. [Regression evidence](../evaluation/results/descriptor-regression.jsonl)

## Analysis integrity as support

SkillSpector already preserves deterministic findings in its primary output when advisory assessment is missing or disagrees. It validates finding IDs and locations and annotates review state. This is direct prior art for the broad evidence-preservation idea. Cisco's optional adjudicator can demote an eligible deterministic HIGH/CRITICAL finding to INFO after a sufficiently confident model false-positive verdict, retaining original severity for audit. Its is-safe flag considers remaining HIGH/CRITICAL findings, so demotion can change the top-level verdict without deleting the finding. Cisco excludes analyzability findings from adjudication. This is about static findings. No comparable runtime-evidence override was established in the inspected Cisco path. SkillWard's runtime status uses collected phase-two logs, distinguishes incomplete and timeout outcomes, and warrants a native test before drawing conclusions about plugin or model trust. [SkillSpector merge](https://github.com/NVIDIA/SkillSpector/blob/636e4293e81c1e49b6730e011e2cdbc1029bd93a/src/skillspector/nodes/meta_analyzer.py#L488-L625) · [Cisco adjudicator](https://github.com/cisco-ai-defense/skill-scanner/blob/c558c421157c546ec417cf23778ce81a3a8f35fd/skill_scanner/core/analyzers/adjudicator.py#L697-L845) · [Cisco gate and exclusion](https://github.com/cisco-ai-defense/skill-scanner/blob/c558c421157c546ec417cf23778ce81a3a8f35fd/skill_scanner/core/scanner.py#L873-L913) · [Cisco verdict](https://github.com/cisco-ai-defense/skill-scanner/blob/c558c421157c546ec417cf23778ce81a3a8f35fd/skill_scanner/core/models.py#L218-L249) · [SkillWard runtime status](https://github.com/Fangcun-AI/SkillWard/blob/7e406b78dcc18a1cb95cd6a616c3b9f5928d4345/guardian-api/guardian.py#L1038-L1078)

The existing paired Qwen trial and SmolLM pilot remain available, as does the deterministic forced-response control. Their fixtures were authored for this project. Independently authored multi-model integrity trials with native injection-detector controls were not completed in this follow-up. No reporting policy can restore an operation that profiling never observed. The native SkillWard container comparison remains blocked on this VPS and has no simulated stand-in score. [Prior integrity evidence](../docs/skillguard/05-analysis-integrity.md) · [Repository comparison](../docs/skillguard/04-repository-comparison.md)

## Reproduce

```sh
python3 -B -W error evaluation/context_sprint.py --extended --coverage-study --mixed --seed 700321 --cases 240 --budget 16 --output /tmp/coverage-16-new.jsonl
python3 -B -W error evaluation/context_statistics.py /tmp/coverage-16-new.jsonl
python3 -B -W error evaluation/profile_policy_regression.py
python3 -B -W error evaluation/descriptor_regression.py
python3 -B -W error evaluation/temporal_benchmark.py
```
