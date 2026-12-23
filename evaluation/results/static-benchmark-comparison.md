# Static analysis on public benchmarks: SkillGuard vs Cisco vs NVIDIA SkillSpector

Run 2026-12-19, read-only: no case was executed. Each case was copied to a scratch
folder without answer files (SkillTrustBench `VETTING_REPORT.txt`, manifests).

- SkillGuard: `evaluation/static_benchmark.py` (rules + text classifier, `src/skillguard/static`).
- Cisco skill-scanner 2.3.2, native default scanner with the wheel's CEL helper:
  `evaluation/cisco_folder_scan.py`. HIGH/CRITICAL -> malicious, MEDIUM -> suspicious.
  Re-running it on SkillTrustBench SKILL.md reproduced the recorded run exactly (556/556 same predictions).
- NVIDIA SkillSpector: the recorded SKILL.md-only run (`nvidia-556-scores.jsonl`); not run on MalSkillBench.

Labels: SkillTrustBench v1.1, 556 cases, the pinned index (316 malicious / 74 suspicious / 166 normal).
MalSkillBench `main` at 1a82bb22f (2026-11-21), `Dataset/Skills`: 3,434 malicious / 3,914 benign.
Cisco failed on 4 MalSkillBench cases (SKILL.md not UTF-8); they are left out of its scores.

## Whole Skill folder (how a Skill is used)

| Tool | SkillTrustBench Macro F1 | malicious found | benign flagged | MalSkillBench Macro F1 | malicious found | benign flagged |
|---|---|---|---|---|---|---|
| SkillGuard | **0.796** | 262/316 (82.9%) | **8/166 (4.8%)** | **0.703** | 1,532/3,434 (44.6%) | **59/3,914 (1.5%)** |
| Cisco | 0.570 | **275/316 (87.0%)** | 36/166 (21.7%) | 0.686 | **1,639/3,434 (47.7%)** | 350/3,910 (9.0%) |

SkillTrustBench: three-class Macro F1; "benign flagged" = normal predicted suspicious or malicious.
MalSkillBench: binary, strict (only "malicious" counts as found). SkillGuard screening
(suspicious also counts): 1,593 found, 127 benign flagged, Macro F1 0.706.
Accuracy: SkillTrustBench SkillGuard 84.4%, Cisco 74.1%; MalSkillBench SkillGuard 73.3%, Cisco 70.8%.

MalSkillBench malicious found, by attack vector (whole folder, strict):

| Vector | SkillGuard | Cisco |
|---|---|---|
| Code injection (CI) | 378/621 (61%) | 358/621 (58%) |
| Mixed (MIXED) | 257/361 (71%) | 224/361 (62%) |
| Prompt injection (PI) | 86/484 (18%) | 193/484 (40%) |
| Wild / other | 811/1,968 (41%) | 864/1,968 (44%) |

## SKILL.md only (the same input for every tool)

| Tool | SkillTrustBench Macro F1 | malicious found | benign flagged | MalSkillBench Macro F1 | malicious found | benign flagged |
|---|---|---|---|---|---|---|
| SkillGuard | **0.635** | **258/316** | 5/166 | 0.496 | 532/3,434 | **27/3,914** |
| Cisco | 0.344 | 107/316 | **3/166** | **0.582** | **964/3,433** | 160/3,910 |
| SkillSpector | 0.211 | 14/316 | 35/166 | — | — | — |

## SkillGuard rules alone (no classifier)

| Scope | SkillTrustBench Macro F1 | malicious found | MalSkillBench Macro F1 | malicious found | benign flagged |
|---|---|---|---|---|---|
| Whole folder | 0.188 | 16/316 | 0.384 | 128/3,434 | 57/3,914 |
| SKILL.md only | 0.174 | 9/316 | 0.371 | 80/3,434 | 28/3,914 |

Rerun 2026-12-19 after the SKILL.md rules (hide-from-user, fixed reply, read-keys-then-upload) were
added. Before them: whole folder 15/316, and on MalSkillBench 112/3,434 found with 54 benign flagged;
SKILL.md only 62/3,434 with 24 benign flagged. The rules plus classifier rows above did not change.
A first version also counted `sudo` and `curl | bash` in a document's shell block as malicious,
which flagged 124 more benign MalSkillBench Skills (install steps). Those now count only as
permissions. The blocks still run in the decoy sandbox.

## Caveats

- **Training overlap.** The classifier's README reports a "fixed validation set" (168) and a
  "held-out set" (300) on these same benchmarks, so other cases of them may have been used to
  train it. The split lists are not in the repository and MalSkillBench has no cases added after
  the model (last commit 2026-11-21, model in the repository since 2026-12-06), so overlap cannot
  be excluded. The classifier's scores are therefore an upper bound. Two signs it did not simply
  memorise these sets: its whole-set scores are close to its README's validation scores (84.4%
  vs 86.31% accuracy on SkillTrustBench; 73.3% vs 73.67% on MalSkillBench), and on ten new
  synthetic Skills (`evaluation/SKILLWARD_COMPARE.md`) it flagged every one, benign controls included.
  The rules alone cannot have memorised cases.
- **Static only.** Nothing here measures what the sandbox observes; see the dynamic results.
- The archive's own `case_manifest.jsonl` differs from the pinned index in 5 labels; scored
  against it, SkillGuard's whole-folder Macro F1 is 0.813 instead of 0.796.

Per-case files: `skillguard-static-{skilltrustbench,malskillbench}-{manifest,full}.jsonl`,
`cisco-default-{skilltrustbench,malskillbench}-full.jsonl`, `cisco-default-malskillbench-manifest.jsonl`.
