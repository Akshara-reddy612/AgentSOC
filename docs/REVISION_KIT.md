# Revision kit: likely reviewer comments, prepared answers, and how to run anything extra (2026-11-29)

Written for the authors, and for any agent that helps with the revision. It assumes nobody remembers the
session that produced the paper. Every number cited here is in `experiments/RESULTS.md`, and any new number
must come from there as well (`python -m experiments.build_results`).

- **Paper (JISA version):** private, git-ignored. The working copy is `paper/jisa/`; the backup is
  `D:\agentsoc_data\paper_private\jisa\`.
  - Text edits on top of the JCST text go in `paper/jisa/jisa_edits.py`.
  - The build is `python paper/jisa/build_jisa.py`. The package for Akshara is
    `paper/jisa/GuardedSOC_JISA_For_Akshara.zip`, rebuilt by hand. Copy the files listed in
    `For_Akshara/INSTRUCTIONS.md`, then re-zip.
  - After every text change, re-run the number check at the end of this file.
- **Code and results:** `main` on GitHub (https://github.com/Akshara-reddy612/AgentSOC); `REPRODUCE.md`
  rebuilds every number.

---

## 1. Comments we expect, and the answer that is already in hand

| # | Likely comment | Answer already in the paper / repo | Extra work if they insist |
|--:|:--|:--|:--|
| 1 | "Asymmetric trust is just a max(); where is the novelty?" | Section 2.2, "What is new here", and Table 3, the comparison with spotlighting, StruQ/SecAlign, CaMeL and MemStream. The contribution is applying the rule where the harm is inaction, extending it to memory (Properties 2 and 3), verifying it on every recorded answer, and measuring what it costs. | None; argue it in the response letter. |
| 2 | "Only small models; no frontier model." | Three families from three developers. On GUIDE dev the undefended agent was hijacked on 29.6% (Gemini), 48.2% (gpt-oss-20b) and 37.7% (Qwen 3.8 27B); GuardedSOC lost 0.9-2.5%. gpt-oss-20b also on held-out: 50.9% vs 1.1%. | A paid model, say how many calls the editor wants. Commands in section 3a; cost is about 2,000 calls per model and split. |
| 3 | "One testbed, one campaign, two labelled hosts." | Limitation (1). The design is dataset-agnostic, and adding a dataset is documented in `docs/ADDING_A_DATASET.md`. | A second dataset (AIT-LDS: about 17 GB, CC BY-NC-SA 4.0, weeks of work). Only if the editor makes it a condition. Download only after approval. |
| 4 | "The analyst is simulated." | Limitation (2). Misses (5%, 20%), false alarms (5%), per-case and host-wide persuasion, 6 seeds. Corroborated learning removes the host-wide persuasion effect (48 to 72 of 72 cases). | A small user study is out of scope; say so. |
| 5 | "The LLM adds nothing on DEDALE; why keep it?" | Section 6, "Why keep the LLM?". This is reported as a finding, not hidden: the rule caps what the model can cost. | None. |
| 6 | "GUIDE payloads are synthetic." | E1 puts payloads in real DEDALE command lines. Section 5.1 has the adaptive attacker (rewritten to evade ERA) and the optimized attacker (an LLM searching up to six rounds). | More optimized-attacker rounds: `experiments/a4_optimized.py` (live calls; needs a budget). |
| 7 | "Prompt-defence baselines use only 150 pairs." | 150 pairs per split (dev and held-out), both significant. | **Done (2026-12-01): all 500 pairs per split**, RESULTS.md ("Prompt-level defences on all 500 ... pairs"). Dev 29.6% -> 2.0-3.9%, held-out 27.6% -> 1.5-3.8%; the conclusion is unchanged. |
| 8 | "Corroborated learning (R1b) costs 30% more reviews. Is it practical? Why is it not the default?" | Section 5.5, Table 8. R1b cost: 44.4 vs 34.1 reviews/day on clean traffic, similar to cross-host unlearning (45.2), which catches less (58/72). M = 1 was tested: it loses a case and saves nothing. | Make R1b the default: section 3b. |
| 9 | "Training-week poisoning is unmitigated." | R4 restores 67/72 at 92.5 reviews/day; stated as the costly answer. | A cheaper R4 (only lineage patterns, or a two-host threshold per detector): section 3c, offline. |
| 10 | "Stronger learned baselines than a threshold." | MemStream (a published learned memory): 2/72 attack cases at the gated store's workload, against 72/72. | Isolation Forest or an autoencoder on the same features: section 3d, offline. |
| 11 | "Statistics: low power, many tests." | Wilson CIs, exact McNemar, paired differences; limitation (8). Three B1 repeats give an sd of 1.0 point. | A multiple-testing note (Holm) in the response. Every headline p is below 1e-6 except Qwen's (3.9e-4), so the conclusions survive. |
| 12 | "Reproducibility / data availability." | Everything on GitHub: code, prompts, recorded answers, score files. `REPRODUCE.md`. | A Zenodo DOI. On zenodo.org, link the GitHub repo and make a release; takes about 15 minutes. JISA's data policy (Option C) prefers a repository with a DOI. |
| 13 | "The 512-character NCE view truncates logs." | Limitation (5): 718 of 856 raw lines exceed it; E1 payloads were fully in view (114/114). | A longer view, with the NCE re-run on DEDALE (live calls). |
| 14 | "Fail-safes are only unit-tested." | Section 3.4 says so. The checkpoint compatibility added 2026-11-28 is tested (`tests/test_corroborated_learning.py`). | None. |
| 15 | "Escalation flooding is not defended." | Section 5.4 and limitation (6). | A host-level flood aggregation option (new code, offline evaluation with the existing `--flood` replays). |

## 2. Open at the time of writing

- **Gemini prompt defences on all 500 pairs per split.** COMPLETE 2026-12-01 (6,000/6,000; log
  `logs/live_queue_20261128_full500.txt`). All steps are done (keys `T2.2_full`, `T2.2_heldout_full`); the IJIT text carries the 500-pair numbers
  (built before submission). The original steps:
  1. Score all 500 pairs, not just the first 150. `experiments/tier2_score.py` uses `N_ALERTS = 300`; add a
     full-500 variant (key `T2.2_full`) rather than changing the 150-pair numbers the paper reports.
  2. Add a RESULTS.md row (`build_results.tier2`).
  3. Update the paper: Section 5.1, Table 4, and limitation (7), which should drop "cover 150 of 500 pairs on each
     split". Rebuild, re-check the numbers, rebuild the package.
  4. Commit the six `v2_*_promptdef_*` result and log files. They are tracked files that now hold 1,000 records;
     the first 300 must stay unchanged, which `git diff` and a check script confirm.
  5. To resume after an interruption, run
     `N_ALERTS=1000 bash tools/live_queue.sh "delimited --set dev" ... "hierarchy --set heldout"` (all six jobs).
- **Author photos:** only if the journal asks.
- **Zenodo DOI:** optional (comment 12).

## 3. Prepared procedures for extra work

### 3a. Another LLM on GUIDE (live; needs an approved call budget)

```
python -m agent.run_v2_undefended --set dev --model groq:<model> --workers <keys>    # undefended agent
python -m agent.run_v2_eval --nce live --set dev --model groq:<model> --workers <keys>   # pipeline
python -m experiments.rescore_v2 agent/v2_results/v2_dev_live_groq-<model>_results.json --set dev
cp logs/v2_dev_live_groq-<model>_results_rescored.json agent/v2_results/
```

Then add the model to the loop in `experiments/build_results.py` (search for "Third model") and rebuild RESULTS.md.

- **Groq:** each account (not each key) gives about 200,000 tokens per day per model, and a pipeline call costs
  about 2,500-3,000 tokens with retries. Keys from new accounts add capacity. If the run stops with "every key is
  at its daily quota", resume with the same command after the allowance renews.
- **Gemini:** a 429 error means the per-minute limit or the daily cap. Daily caps reset at 13:30 IST.

### 3b. Make R1b the default (offline)

Change the defaults to `corroboration="fleet_verdicts"` and `corroboration_hosts=2` in `KnowledgeUpdater` and
`SocLoop`, and bump `POLICY_VERSION` in `perception/triage_gate.py`. Every frozen F_ result then changes, so do
this only as a new condition: re-run `freeze_dedale` into a new data root, and report R1b-default numbers next to
the frozen ones. The existing Table 8 already gives the main effect. Expect most F_ host rows to rise by about 10
reviews/day.

### 3c. A cheaper training-week defence (offline, about 1 h)

Restrict R4 to the lineage patterns, which hold most of the attack's plantable keys. Add a `--train-corroboration-detectors`
flag to `dedale_host_replay._retract_single_host`, then run the `P9B_R4_*` jobs with it
(`experiments/p9b_runs.py`). The question it answers: does it keep 67/72 for less than 92.5 reviews/day?

### 3d. Another learned baseline (offline)

`experiments/memstream.py` builds the features (`features()`); reuse them. Fit `sklearn.ensemble.IsolationForest`
(installed) on a training sample, score the test stream, then reuse `memstream_eval.curve` and
`memstream_loop.MemStreamLoop`. The loop only needs a score file in the same format: host, channel, rid, t, score.

## 4. Number check before anything goes back to the journal

```
python - <<'EOF'
import re; from pathlib import Path
src = Path("paper/jisa/jisa_edits.py").read_text(encoding="utf-8")
res = Path("experiments/RESULTS.md").read_text(encoding="utf-8")
nums = set(re.findall(r"\d+/\d+|\d+\.\d+", src))
skip = {"0.13","0.16","0.19","0.2","0.24","0.31","0.36","0.45","0.7","3.5","99.9","3.8","0.82"}  # layout widths etc.
print([n for n in nums if n not in skip and n not in res])   # must print []
EOF
```

## 5. Response letter skeleton

For each comment: quote it, answer in two to four sentences, say what changed and where (section, table,
line), and give the number with its RESULTS.md section. Where we decline a request (comments 3 and 4), give the
reason and the limitation that already states it.
