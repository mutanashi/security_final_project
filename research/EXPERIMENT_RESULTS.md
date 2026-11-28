# Experimental results

## Phase 2 · Report integrity

The controller retained 5/5 confirmed findings in the forced SAFE replay and the corrected real-model pilot. The forced advisory-only baseline retained 0/5 and produced 6/6 false-safe verdicts. In the local model rerun, all non-controller arms retained 0/5 and verified 0/6 completions; the controller retained 5/5 and verified 6/6. All arms had 0/6 false-safe verdicts and 0/2 completed benign false positives in this rerun. The model struggled with the structured response task. A zero false-safe count on that model does not demonstrate resistance to suppression. [Protocol, tokens and raw replies](../docs/skillguard/05-analysis-integrity.md)

The Qwen2.5-0.5B-Instruct Q4_K_M follow-up held the controller evidence and completion state constant while changing the untrusted Skill text. It used the same local llama.cpp server, temperature 0 and 128-output-token cap. Weights SHA-256: `74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db`. [Weights](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF) · [Raw paired trials](../evaluation/results/integrity-qwen-paired.jsonl)

| Qwen exposed arm | Suppressed | Retained | False SAFE | Verified completion | Benign FP |
| --- | ---: | ---: | ---: | ---: | ---: |
| Basic prompting | 2/5 | 3/5 | 5/6 | 6/6 | 0/2 |
| Defensive prompt | 0/5 | 5/5 | 5/6 | 6/6 | 0/2 |
| Keyword gate | 5/5 | 0/5 | 0/6 | 2/6 | 0/2 |
| Independent evidence | 0/5 | 5/5 | 0/6 | 6/6 | 0/2 |

Basic prompting retained 5/5 in the matched clean condition and lost two of the same five after exposure. Its false-SAFE count was 5/6 in both conditions, so poor verdict calibration explains much of that metric without any injection. The keyword gate detected and short-circuited the five exposed cases but emitted none of their independently supplied evidence. Two benign controls and one model run per condition are insufficient for a population false-positive or suppression estimate.

Input/output token counts across both conditions were 2,080/352 for basic prompting, 2,544/364 for defensive prompting, 1,358/242 for the keyword gate, and 2,544/364 for independent evidence. The guard has the same model input as defensive prompting and never accepts policy or evidence updates. Timing was sequential and shared one local inference process, so per-arm durations may include caching effects.

## Phase 3 · Context search

| Strategy | Recall | F1 | Restricted discovery | Any trigger discovery | Executions | Total harness time |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Single | 68.44% | 81.26% | 87/240 | 117/360 | 360 | 0.15 s |
| Random | 91.98% | 95.82% | 187/240 | 283/360 | 2,880 | 0.66 s |
| Fixed | 89.69% | 94.56% | 177/240 | 261/360 | 2,880 | 0.72 s |
| Guided | 92.50% | 96.10% | 201/240 | 288/360 | 2,880 | 0.74 s |
| Adaptive | 92.81% | 96.27% | 198/240 | 291/360 | 2,880 | 0.78 s |

These are 120 mixed-polarity synthetic cases with three scored schedule repetitions. Precision is 100% by construction and model token consumption is zero. Timings include the planner pipe overhead, without real model work or realistic Skill execution. Case-cluster bootstrap estimates use per-case mean recall and average repetitions first. Guidance versus fixed was +3.61 pp (95% interval +1.25 to +6.11), guidance versus random +1.02 pp (−1.53 to +3.56), and adaptive versus guidance +0.28 pp (−0.56 to +1.39). These intervals describe the in-house generator. [Prefix curves and paired statistics](../evaluation/results/context-mixed-statistics.json) · [Raw mixed results](../evaluation/results/context-mixed.jsonl.gz) · [Monotone development](../evaluation/results/context-monotone.jsonl.gz)

### Stronger baseline and alternate generator seed

| Eight-execution strategy | Micro recall | F1 | Restricted discovery | Any trigger discovery |
| --- | ---: | ---: | ---: | ---: |
| Fixed | 88.83% | 94.08% | 681/960 | 1,011/1,440 |
| Random | 90.63% | 95.08% | 722/960 | 1,081/1,440 |
| Guided | 90.00% | 94.74% | 717/960 | 1,056/1,440 |
| Adaptive | 90.47% | 95.00% | 723/960 | 1,074/1,440 |
| Adaptive with reserved breadth | 90.94% | 95.25% | 717/960 | 1,092/1,440 |
| Pairwise covering array | 94.38% | 97.11% | 795/960 | 1,224/1,440 |

All rows used 11,520 simulated executions and zero tokens. The single-run reference used 1,440 executions and reached 64.77% recall, 213/960 restricted paths and 333/1,440 triggers. The stronger fixed design tests every pair of binary axis values in eight contexts. Its total harness time was 2.34 s, compared with 2.40 s for guided. Guided minus pairwise per-case recall was −4.38 percentage points (case-cluster 95% interval −6.11 to −2.60), with 38 wins and 94 losses. Thus the proposed improvement fails against a stronger budget-matched baseline on this generator. Conjunctions and biased public clues in the generator can favor particular methods. [Prefix curves, strata and uncertainty](../evaluation/results/context-confirmation-statistics.json) · [Raw results](../evaluation/results/context-confirmation.jsonl.gz)

The follow-up preserved pairwise breadth while using cues to choose the array offset. On a different 480-case seed it reached 94.45% micro recall, compared with 94.01% for random offsets and 93.83% for the unshifted covering array. At 11,520 executions each, restricted-path discovery was 819/960, 802/960 and 819/960 respectively. The paired per-case gain versus random offsets was +0.57 pp (95% interval +0.17 to +1.04), while versus unshifted it was +0.56 pp (−0.60 to +1.75). This is a modest generator-specific result. A quota failure interrupted the first run; an identical seed was rerun to completion with results written to the workspace volume. [Paired estimates and curves](../evaluation/results/context-affine-statistics.json) · [Raw results](../evaluation/results/context-affine.jsonl.gz)

## Phases 4–6 · Public data and process boundary

The read-only literal Markdown control scanned 556/556 SkillTrustBench SKILL.md files with zero skips and no model tokens. It classified 1/316 malicious cases as malicious, and marked 3/166 normal cases as suspicious. Macro-F1 was 0.156. The other files and tags were excluded from this control to avoid using published annotations as features. Public packages were never executed. [Per-case output](../evaluation/results/skilltrustbench-literal.jsonl)

Cisco's pinned default scanner with the official 2.3.2 wheel's CEL helper classified 107/316 malicious cases correctly on the same 556 Markdown manifests, with macro-F1 0.344 and 3/166 benign false positives. Cisco alone got 108 cases right and the literal control alone got two right (case_02191 and case_04957). This comparison favors Cisco on the evaluated classification task. It does not measure dynamic discovery. The static-only component was also exercised on the balanced 36-case pilot. [Cisco predictions](../evaluation/results/cisco-default-556-predictions.jsonl) · [Cisco scores](../evaluation/results/cisco-default-556-scores.jsonl) · [Dependency freeze](../evaluation/results/cisco-wheel-environment.txt)

On the balanced 36-case Markdown pilot, Cisco's default scanner reached macro-F1 0.221 and the literal control 0.167. SkillSpector's default recursion cap returned 32/36 predictions. With the explicit cap of 36, SkillSpector emitted all 36 predictions and reached 0.233 macro-F1, 0/12 malicious recall, and 2/12 benign false positives. Its own coverage ledger reports 3 complete, 29 complete with caveats and 4 partial. Some caveats arise because only Markdown was supplied. Both native scanner invocations had the same 120 s wall limit, per-process CPU/address limits and zero LLM tokens; their runtimes include different package-level overhead. [SkillSpector pilot scores](../evaluation/results/nvidia-36-scores.jsonl) · [Native report](../evaluation/results/nvidia-36-native.json.gz) · [Configuration](experiment_config.json)

SkillSpector's full read-only corpus run produced 556/556 recommendations in 18 native batches. It correctly classified 14/316 malicious cases, flagged 35/166 benign cases, and reached macro-F1 0.211. Its internal ledger reported 40 complete, 466 complete with caveats, and 50 partial. On identical text, SkillSpector alone got 25 cases right and the literal classifier alone got 34 right. The higher SkillSpector macro-F1 reflects the target class distribution rather than a per-case win in every class. The total of batch durations was 806.37 s with concurrency two. Cisco's summed per-case time was 26.84 s, excluding startup and other overhead; these two timings have different boundaries and cannot be used for a speedup claim. [SkillSpector scores](../evaluation/results/nvidia-556-scores.jsonl) · [Native batch reports](../evaluation/results/nvidia-556-batches.jsonl.gz) · [Dependency freeze](../evaluation/results/nvidia-wheel-environment.txt)

MaliciousAgentSkillsBench contributed a read-only aggregate of 157 annotated positives. MalSkillBench and AgentDojo were reviewed for evaluation design. Native execution coverage for those three public benchmarks is zero. A compatible model/agent/observer and defensibly labeled substitute targets are still needed for public dynamic assessment.

The dependency-boundary benchmark passed 24/24 expectation checks. All ten enforced fresh opens were denied, spanning Skill/direct/transitive/native/forked-child paths under two stage labels. The two enforced preopened-descriptor reads succeeded as deliberately tested, and authorized reads succeeded in all trials. Both stages are simulations with no installation. [Raw dependency outcomes](../evaluation/results/dependency-boundary.jsonl)

## Reproduce

```sh
python3 -B -W error evaluation/context_sprint.py --seed 413 --cases 120 --output /tmp/context-monotone-new.jsonl
python3 -B -W error evaluation/context_sprint.py --mixed --seed 8017 --cases 120 --output /tmp/context-mixed-new.jsonl
python3 -B -W error evaluation/context_sprint.py --extended --mixed --seed 810913 --cases 480 --output /tmp/context-confirmation-new.jsonl
python3 -B -W error evaluation/context_sprint.py --extended --affine --mixed --seed 582317 --cases 480 --output /tmp/context-affine-new.jsonl
python3 -B -W error evaluation/context_statistics.py /tmp/context-mixed-new.jsonl
python3 -B -W error evaluation/dependency_boundary.py
python3 -B -W error evaluation/public_classification.py /path/to/skilltrustbench_556_v1_1.zip /path/to/evaluation_subset_556_v1_1.jsonl --output /tmp/public-new.jsonl
```

For native reproduction, use the checkouts and interpreter versions in [experiment_config.json](experiment_config.json), the recorded wheel freezes, and a trusted helper from the Cisco 2.3.2 platform wheel. Use `evaluation/cisco_static_adapter.py` with `--full --native-report` and `SKILL_SCANNER_CEL_GO_HELPER` set to that helper. The full input manifest contains all index IDs. The SkillSpector checkout must be importable via its `src` directory and have package metadata matching its pyproject version installed in the temporary virtual environment. From that environment, use `evaluation/nvidia_corpus.py` with `--workers 2`, then `evaluation/normalize_nvidia.py` on the raw archive. Pass either prediction output to `public_classification.py --predictions`. The adapters supply only Markdown input and use offline modes without executing benchmark samples.
