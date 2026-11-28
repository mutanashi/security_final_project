# Novelty and falsification matrix

| Candidate contribution | Counter-evidence and outcome |
| --- | --- |
| Static findings guide dynamic analysis | SkillWard already uses static and LLM findings to route Skill testing; the manifest shapes the runtime task. This broad contribution is rejected. |
| Budgeted multi-invocation evaluation | NMitchem skillscan already provides bounded 1/3/7 runs and a description-based first prompt. This broad contribution is rejected. |
| Dynamic capability inspection, enforcement, and resource controls | MalSkillBench collects traces, Vigil provides kernel-level observation and enforcement, and NVIDIA bounds static analysis. These mechanisms are prior art. |
| Static-guided allocation across explicit runtime contexts | On 120 in-house mixed cases, static guidance beats one fixed schedule and is inconclusive against random at eight executions. A stronger pairwise baseline wins on 480 cases. A cue-guided array offset provides a small improvement over random offsets on another generated cohort, with an inconclusive result against the unshifted array. |
| Evidence-conditioned adaptive context search | This version changes subsequent contexts after partial observations. It trails the fixed baseline on monotone data and is inconclusive versus static guidance on mixed data. |
| Independent mandatory report integrity | Least privilege and deterministic validation are established practices. A small controller demonstration preserves confirmed evidence under replay and a local model's unusable output. Production observer trust and model robustness are open. |

A head-to-head result against SkillWard would require the same harmless held-out targets, comparable agent/tool setup, resource envelope and observed ground truth. No such result is claimed. [Source audit](../docs/skillguard/04-repository-comparison.md)
