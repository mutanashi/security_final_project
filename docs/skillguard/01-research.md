# SkillGuard 研究筆記

依據 [Team 10 期中提案](../../Midterm_Proposal_team10.pdf) 整理。查核日期 2026-11-21。

## 研究問題

第三方 Agent Skill 同時包含 Agent 會讀取的自然語言指令，以及可能被執行的腳本。Agent Skills 規格將 `SKILL.md` 列為必要檔案，並允許附帶 scripts、references 和 assets。SkillGuard 的研究問題是，能否將安裝前的掃描結果與測試時觀察到的行為整理成可審核的權限申請，並驗證使用者批准的政策確實能限制程序。ClawHavoc 可作為研究動機，調查方當時在 ClawHub 的樣本中辨識出 341 個惡意 Skills，這是一次調查的數字。 [Agent Skills 規格](https://agentskills.io/specification) · [ClawHavoc 原始調查的現行發布頁](https://www.paloaltonetworks.com/blog/security-operations/clawhavoc-ai-agent-skills-poisoning/)

## 工具比較

| 工具 | 文件支持的能力 | SkillGuard 中的角色 |
| --- | --- | --- |
| Cisco Skill Scanner | YAML、YARA-X、AST 與資料流、選用的語意分析，支援 JSON / SARIF | 主要離線靜態基線，固定版本、掃描模式與風險映射。[官方儲存庫](https://github.com/cisco-ai-defense/skill-scanner) |
| NVIDIA SkillSpector | 靜態檢查及選用 LLM 語意評估 | 第二組靜態基線。若評估語意模式，應將模式與成本獨立記錄。[官方儲存庫](https://github.com/NVIDIA/SkillSpector) |
| Linux strace | 記錄系統呼叫、參數與回傳結果，可跟蹤子程序 | 觀察檔案、程序與連線事件，將成功、遭拒及其他錯誤分開。追蹤資訊只涵蓋受監控的程序與執行路徑。[strace 手冊](https://man7.org/linux/man-pages/man1/strace.1.html) |
| Anthropic sandbox-runtime | Linux 使用 bubblewrap，提供各自有語意的讀取、寫入與網路設定 | PoC 的第一個政策後端。原生讀取政策以拒絕規則為主，指定允許寫入目錄，網路採核准網域模式。限制家目錄後仍可能讀取系統路徑，應把實際邊界寫入報告。[官方文件](https://github.com/anthropics/sandbox-runtime/blob/main/README.md) |
| NVIDIA OpenShell | 文件列出 Landlock 檔案限制、seccomp、網路與模型供應商政策 | 相關工作與後端擴充候選，PoC 先驗證一個後端。文件描述的控制層不構成對 SkillGuard 匯出政策的形式驗證。[官方文件](https://docs.nvidia.com/openshell/about/overview) |

提案也列出其他掃描器與 agent 評估平台。以上五項優先支撐可重現的比較與完整展示。Cisco 的掃描判定政策與 OpenShell 的執行限制都已存在，因此專題的貢獻可具體寫成「可追溯的證據 → 人工核准 → 經測試的沙箱設定」，並用實驗量化整合的價值。

## Benchmark 查核

| 資料集 | 可引用的數字與標籤 | 建議用途 |
| --- | --- | --- |
| SkillTrustBench | 完整 v1.0 共 5,520 筆，1,643 normal、1,014 suspicious、2,863 malicious。固定 556 筆 v1.1 子集有標籤與內容更新。 | 用同一版 556 筆做三分類離線比較，保留資料版本與實際掃描筆數。[資料卡](https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench) |
| MalSkillBench | 3,944 惡意及 4,000 良性對照。惡意組包含 3,214 生成、703 野外、27 工具附帶案例。生成組的 sandbox + LLM 驗證與野外組的人工驗證是不同來源的標註程序。 | 二分類的跨資料集比較，分來源列結果。良性組是熱門 Skills 組成的對照，應以資料集標籤為準。[作者儲存庫](https://github.com/lxyeternal/MalSkillBench) |
| MaliciousAgentSkillsBench | 98,380 個收集項目，4,287 個靜態標記為可疑，157 個經行為確認為惡意，三層是巢狀集合。 | 用公開統計或離線資料分析野外案例，從確認惡意的子集估計召回率。此子集欠缺良性分母，無法估計誤報率。[作者儲存庫](https://github.com/protectskills/MaliciousAgentSkillsBench/blob/main/README.md) |

三個資料集的標籤和收錄方式不同，應各自報告。使用相同來源的衍生案例時，依原始 Skill 或樣本家族分組，防止規則調整與最終測試使用近似樣本。文獻中的召回率或誤報率只適用於該文獻的版本、模式、門檻與測試集合。
