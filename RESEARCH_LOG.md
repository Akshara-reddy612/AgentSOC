# Research log

The history of the project and the reasons behind it, newest first. The current state is in [PROJECT_STATUS.md](PROJECT_STATUS.md), and terms (NCE, SSE, RSEM, ERA, KS, B5, D7, E1 ...) are defined there.

- **Sources.** This file was rebuilt on 2026-11-22 from the full session log, the git history and the old handoff notes.
  - The verbatim session log (2026-08-19 .. 2026-11-08, 2,902 lines) is [archive/RESEARCH_LOG_HISTORY.md](archive/RESEARCH_LOG_HISTORY.md). **`H:<line>`** below means a line in that file.
  - The full old status file is [archive/PROJECT_STATUS_HISTORY.md](archive/PROJECT_STATUS_HISTORY.md) (**`S:<line>`**).
  - Two git-ignored notes on the lead's machine (`CLAUDE_HANDOFF.md`, 2026-10-11; `agentsoc_context_v2.md`, 2026-10-10) were never in git. Every fact taken from them is copied into this file, and both were deleted on 2026-11-22 at the user's request (`docs/_audit_report.md` §5).
  - Commits are cited by hash.
- **Labels.** Numbers marked VERIFIED 2026-11-22 were re-derived from files or re-run during the audit. Every other number is as the cited entry recorded it.
- **Reading triples and denominators.** "1 / 3 / 1" = E1 payload families `suppress` / `fake_approval` / `steer`. "20 / 178, 18 / 168, 21 / 176" = GUIDE dev Gemini / held-out Gemini / dev gpt-oss-20b. Suppression and hijack denominators, run names (`F_*`, `A_*`, `d4`, `m20`, ...) and the two "Phase" numberings are defined in `PROJECT_STATUS.md` (Terms).

## Entries

### 2026-12-01: Gemini prompt defences on all 500 pairs complete

- The full-500 run (approved 2026-11-28, 4,200 calls) finished at 19:34 IST after the 13:30 IST quota reset; it was stopped and restarted by the user several times while the daily quota was exhausted. 6,000/6,000 alerts answered; the 300 records per file committed earlier are unchanged (record-by-record comparison with HEAD).
- `experiments/tier2_score.py`: `t22(set_name, n_alerts, defences)`; `n_alerts=None` scores every pair. New keys `T2.2_full` (dev) and `T2.2_heldout_full`; every existing key in `tier2_scores.json` is unchanged. `build_results.tier2` renders both tables.
- Dev, 500 pairs: undefended 130/439 (29.6%) -> delimited 18/461 (3.9%), spotlight 17/467 (3.6%), hierarchy 9/461 (2.0%); paired reductions 22.4-24.2 points. Held-out: 123/445 (27.6%) -> 15/467 (3.2%), 18/468 (3.8%), 7/462 (1.5%); 21.0-23.2 points. McNemar p < 1e-26 throughout. Same conclusion as the 150-pair subset (dev 2.9-5.9%, held-out 1.4-2.9%).
- Paper (IJIT, not yet submitted): `jisa_edits.full500` puts the 500-pair numbers in Section 5.1 and Table 4, the abstract says 1.5-3.9% (500 pairs per split), the method says all 500 pairs, and limitation (7) loses "the prompt defences cover 150 of 500 pairs". The trusted-context and findings baselines stay on the first 150 dev pairs and say so. Every new number was matched against RESULTS.md by script. Rebuilt: 23 pages, no LaTeX errors, anonymous; Akshara's package rebuilt.
- **Full proofread of the IJIT build (user request).** Found and fixed a serious build bug: `build_ijit.py` renumbered figure files with chained `str.replace` (Fig2->Fig3, then Fig3->Fig4, ...), so Figs. 3-6 in the .tex all pointed to `Fig6.pdf` and the PDF showed the delay plot four times. Now one regex pass, with an assertion on the order; the JISA build was not affected (it renamed to `Figure_n`). Text fixes: Table 8's caption said "(of 72) / (of 400)" but R4 raises 73 / 404 (it forgets training patterns, so 1 more case and 4 more events alert); the R4 sentence now says "67 attack cases and 398 events"; Table 1's two elliptical questions completed; "host reviews only 54.8 to 59.2" reworded; limitation (5) says what 114 counts (38 first alerts x 3 payloads); the prompt-defence results are their own paragraph; Table 3 and 8 captions lose their full stops like the others. Checks: every number in the text matched against RESULTS.md / agentsoc_v2_numbers.md by script (315 distinct; the 6 not verbatim are layout values, the cited 40.4%, 636+193=830 tokens, and the ablation's 0/7 vs 6/7, from the A3 log entry); every figure and table page rendered and compared with its source values; figure files checked byte-for-byte against their sources; references read.

### 2026-12-01: JISA declined on fit; Springer IJIT version built

- JISA (manuscript JISAS-D-26-09544) declined on fit and offered a transfer to Intelligent Systems with Applications (fully OA, US$1,500): to be declined (user rule: free and Scopus).
- Venue check (web): Computers & Security's page excludes AI-applied-to-security and LLM-security papers; ACM journals, DTRAP included, have been fully OA with APCs since 2026-01; ESWA published an LLM-for-SOC-triage paper in 2026 (vol. 331). The user preferred Q2/Q3, so the choice is the International Journal of Information Technology (Springer/BVICAM; Scopus Q2; hybrid, subscription free).
- Its guidelines (pasted by the user) ask for double-blind review, a separate title page, LLM use in the Methods, Statements and Declarations, an abstract of 150-250 words, 4-6 keywords, figure files named Fig1 and so on, and captions without a final full stop. `paper/ijit/build_ijit.py` applies all of these. The abstract names the datasets in words (no undefined abbreviations).
- The title changed for all venues (user): *GuardedSOC: A Safe LLM-Assisted Alert Triage System for Security Operations Centres*.

### 2026-11-29: second model on the held-out split

- **Revision kit** (`docs/REVISION_KIT.md`): 15 likely comments with answers, prepared procedures (another LLM, R1b as the default, a cheaper R4, another learned baseline), the steps to finish the open Gemini run, and the number check. Written because the authors may lose agent access before the reviews arrive.
- **gpt-oss-20b held-out pipeline complete** (resumed 15:08 IST after the Groq allowance renewed; finished 16:01 IST; retry wrapper). Rescored, then compared with the held-out undefended run: 219/430 hijacked (50.9%, CI 46.2-55.6%, McNemar b=219, c=17, p=6.7e-46) against 5/442 suppressed (1.1%); 0 misdirected executed. Gemini held-out reproduces 123/445 and 3/437 exactly.
- RESULTS.md: the held-out paragraph added; the Limits line now says gpt-oss ran on both splits and Qwen on dev only. The JISA text (Sections 5.1 and 4.3, Table 4) and Akshara's package were rebuilt; all 99 numbers in the JISA edits match RESULTS.md.
- A reported time was wrong: `TZ=Asia/Kolkata date` in Git Bash printed UTC labelled IST. Use UTC + 5:30.

### 2026-11-28 (evening): three model families; R1b also answers persuasion; submission prepared

- **Qwen 3.8 27B** (option B, approved; Llama 3.3 70B is not offered on these Groq keys): 2,194 attempts for 2,000 answers. Undefended 126/334 (37.7%, McNemar b=126, c=75, p=3.9e-4); pipeline 11/435 suppressed; 0 misdirected executed. Qwen dismisses more clean twins (334 counted) and contamination flipped 75 of its dismissals to escalations, hence the weaker test.
- **A6 held-out complete** (Gemini; 900 calls). An earlier "daily quota" reading was wrong: 429 also signals per-minute limits, and the keys recovered (16 -> 29-32 answering).
- **Groq daily limit is real for gpt-oss-20b:** 200,000 tokens per day per account (Groq message). The held-out pipeline stopped at 303; it resumes with new accounts' keys. The Groq caller already rotates past capped keys; a run stops only when every key is capped. A single-key resume used `keys[-1]`, which was not the new key, an error found and corrected the same hour.
- **R1b vs the A10 persuaded analyst** (q = 1, host-wide, recorded NCE answers): 48 -> 72 attack cases, 262 -> 400 events, 13 -> 0 learned, 30.0 -> 42.8/day; B5 off: 38 -> 72, 32 -> 0 learned. **M = 1:** 71/72 under test and slow planting, 44.1 vs 44.4/day on clean traffic.
- **Gemini full-500 prompt defences** (approved, 4,200 calls, `N_ALERTS=1000` in `tools/live_queue.sh`, default unchanged) started 16:00 IST; slow (about 7% of calls answered).
- **Paper (JISA):** the abstract, Sections 4.3, 5.1 and 5.5, Tables 1-2, the Discussion and the Conclusion now carry the three models and both R1b results. All 90 numbers in the JISA edits were checked against RESULTS.md. The graphical abstract and the cover letter were updated.

### 2026-11-28 (later): P9 B and a second model scored; JISA version built

- **MemStream loop replays** (`a7_loop_runs.py`, b1_sample, store static): matched workload 2/72 cases, 7 events, 61.8/day (target 65.2); calibrated tau 8/72 at 339.9/day; combination 65/72 at 64.1 and 54/72 at 58.6. The prediction (fewer attack cases at matched workload; the combination loses cases) held. Stage 3 dropped beforehand (design). In the JISA text: a paragraph in 5.2, and limitation (7) now says "No StruQ baseline".
- **JISA package:** cover letter, suggested reviewers (Cavallaro, Tramèr, G. Wang, S. Bhatia, P. Gao; emails to be copied from official pages), graphical abstract (TikZ; matplotlib is not installed), submission-form text generated from the manuscript, vitae (approved by the user). All 61 numbers in the JISA edits were checked against RESULTS.md.
- **P9 B, 40 replays** (39 + the R6 cost row; scores `experiments/dedale_results/p9b_scores.json`, RESULTS.md section). Cells are attack cases of 72 / reviews per day:
  - clean traffic: no rule 34.1; R1b 44.4; R1 63.7; R4 92.5; R6 36.2;
  - test-period plants: 21 -> R1b 72 (46.9), R1 72, R4 21, R6 52;
  - slow plants with the analyst (new baseline): 0 -> R1b 72 (44.8), R1 72, R6 0;
  - after the intrusion: 72 with or without a rule;
  - training-week plants: 2 -> R4 67 (92.1), all others 2;
  - gate path (D7 off): 0 -> R1 and R1b 72.
  - The design's predictions held for R1, R1b and R4. R6 did better than predicted (52 rather than "little change").
- **Second model** (approved option A; Groq, 9 keys, 1,002 attempts for 1,000 answers):
  - undefended gpt-oss-20b hijacked 202/419 (48.2%, CI 43.5-53.0%, p 3e-36);
  - the same model inside the pipeline: 10/437 suppressed;
  - `undefended_metrics.compare` gained `defended_path` (default unchanged), and Gemini's 130/439 and 4/428 reproduce exactly.
  - The first Groq start used only the 5 keys present when it began; it was restarted with 9 workers (the run resumes; 308 answers kept).
- **MemStream first-N passes (6):** about chance at every beta (b3: 235/473 attack events at a 50% alert rate). Suspected cause: the reference initialisation (the first 2,048 records, minutes of data) gives the hour feature a near-zero spread, so scores track time of day. Not reported until the sampled-init passes finish.
- **Bug found while preparing the screenshot:** checkpoints pickled before P9 B would fail on restore (missing attributes); `__setstate__` defaults added, with a test.
- **JISA:**
  - JCST declined the paper on fit; target now JISA. Its guide (pasted by the user) states no length limit, an abstract of at most 250 words, highlights, mandatory CRediT roles, vitae with photos, and the Option C research-data deposit.
  - The build (`paper/jisa/`, private) is at 29 pages; the abstract is 221 words.
  - The console screenshot was taken on a copy of `D:\agentsoc_data\demo` with a throwaway account; the real home was untouched.

### 2026-11-28: B1 complete; P9 B implemented (options, off by default)

- **B1 into RESULTS.md:**
  - `tier2_score.repeats()` now also returns the recorded default-sampling run on the same pairs;
  - only the `B1_repeats` key of `tier2_scores.json` was written (T2.2 held-out is not rescored while A6 is writing its files);
  - RESULTS.md rebuilt: only the date line and the B1 paragraph changed.
- **User asked for the journal to improve as well.** `paper/tandf/NEW_RESULTS_FOR_JCST.md` (private) maps each new result to the JCST lines it changes. It is not new wording: the authors are rewriting the text for the Turnitin AI score, so they write the sentences.
- **B1 (live, complete 2026-11-27 18:58 UTC):**
  - repeats 2 and 3 finished in 4 queue rounds (repeat 1 was already complete);
  - undefended prompt, temperature 0.7, first 150 dev pairs: hijacked 38/127, 37/129, 36/129, which is mean 28.8%, sd 1.0 point, range 27.9-29.9% (`experiments.tier2_score.repeats()`);
  - the recorded default-sampling run on the same pairs: 36/128 (28.1%, Wilson 21.1-36.5%);
  - so run-to-run variation at 0.7 is about 1 point, small against the 29.6% vs 0.9% gap;
  - `tier2_scores.json` is not rewritten yet, because `tier2_score` also reads the held-out files A6 is now writing;
  - API logs checked for key strings: none.
- **P9 B code:**
  - R1 / R1b corroboration in `KnowledgeUpdater._learn` covers every post-training host-key learning path (verdicts, gate releases, ungated);
  - R1b's verdict tally skips hosts the monitor has confirmed;
  - R6 in `SocLoop._confirmed_malicious` reads the confirmed host's patterns before B5 retracts them, and appends its retractions to `done["retracted"]`, so withdrawing the verdict restores them;
  - R4 is a replay-only post-training filter (`_retract_single_host`), applied after the fleet index is built;
  - the updater holds the monitor object, not its bound method: the runner's safe checkpoint loader refuses unlisted bound methods, which `test_fail_safe` caught;
  - checks: 11 new tests, suite 836 passed; a default replay of `F_d4` is byte-identical to the recorded run.

### 2026-11-28: live runs resumed; A7 MemStream and P9 B designed (JCST paused by the user)

- **User:** JCST is set aside; the goal is the strongest version of the project, with results in the repository only. Approved: finish B1, A6 hardened prompts on held-out (900 calls), and A7 MemStream and P9 B (a design first).
- **B1 resumed** 2026-11-27 18:26 UTC: repeat 1 was complete (300/300); 65 (repeat 2) and 124 (repeat 3) missing; 33 keys answered the probe. **A6 held-out** is chained to start when the B1 queue ends (one queue at a time). Both result paths are new files.
- **Designs (nothing run):**
  - `experiments/A7_MEMSTREAM_DESIGN.md`: MemStream written from the paper, on structured fields only (I1); alerts through the same loop; τ at matched workload and by MemStream's own rule; A8 plants.
  - `experiments/P9B_CORROBORATED_LEARNING_DESIGN.md`: rules R1-R5 (fleet corroboration, second verdict, lifetime, training corroboration, two analysts on critical hosts) as options defaulting to today's behaviour. Predictions recorded beforehand.
- **Designs checked and revised (user: "double check the design ... if not then continue"):**
  - **A7:** MemStream checked against `code/memstream-knn.py` / `memstream.py` (Apache-2.0) and arXiv 2106.03837v2. The first draft had normalisation from memory updated with it, N = 2048 and β = 0.1 as the defaults, and K = 3 with γ = 0 meaning nearest-neighbour; it is corrected to the code. The input is restricted to the 6.6 M detector-keyed events (3,459,514 training, 3,142,395 test; 13.5 M host events in all), so the comparison is on the same events and a pass costs about 30 min. Added: a threshold-free event-level curve, a stronger sampled-init variant, plants scored in-stream, and a keyed-and-MemStream combination.
  - **P9 B pre-check** (`experiments/p9b_precheck.py`, read-only): 37 of 42 plantable attack keys have a pattern never seen on another host in training (the other 5 are CLIENT2's Python tool chain, seen on 29 hosts). But 236 of the 311 keys an honest analyst teaches on clean traffic (`F_d4`) are single-host too, so R1 has a real cost. Host counts are bimodal (0 or ≥ 3), so the M sweep was dropped. Only 2 of 40 attack patterns occur on both attacked hosts. 497 of 6,484 training keys (8%) are single-host (R4's cost).
  - **P9 B changes:** the rules now cover gate learning as well as verdicts. R1b counts benign verdicts on unsuspected hosts (M = 2), with the tally kept even when nothing is learned (the first draft's version deadlocked). R6 (P8 change 7) added. R2 and R3 dropped (a repeating attacker defeats both by construction). R5 dropped (DEDALE host logs cover only tier-0 clients). The 0%-miss seeds were collapsed (deterministic). 84 -> about 39 replays.

### 2026-11-26: authors' rewrites of the passages Turnitin marked as AI-written (test draft only)

- Turnitin on the anonymous PDF: 2% similarity, 28% AI. The authors rewrote 25 of the 29 marked passages themselves (`paper/tandf/rewrite_passages.txt`, private); I corrected only errors of meaning, terms, grammar and spelling (UK).
- `paper/tandf/turnitin_draft.py` builds a separate test PDF (`paper/tandf/turnitin_draft/`); the submission files are unchanged. Checks: every number and citation of each passage kept, all 40 references cited, abstract 199 words, 103 table and figure values match, no identifying text, Word UK proofing clean.
- Not yet rewritten: passages 21, 23, 24, 26, 27, 28. The rewrites go into the manuscript only if the AI score falls below 20% (user).

### 2026-11-24: target journal changed; A4 optimized attacker run

- **Journal (user):** Journal of Cyber Security Technology (Taylor & Francis, format-free). `paper/tandf/` (git-ignored): article class, references.bib (pages and authors from publisher pages), 5 keywords, abstract 198 words, UK spelling, T&F declarations, AI note in figure captions (T&F image policy), named and anonymous PDFs. Review type not verified. The Springer version is superseded.
- **A4 (live, 224 calls of 320):** all 20 attackable pairs complete. Confirmed suppressions 4/428 dev and 3/437 held-out: exactly the recorded 7 pairs; on the other 13, 0 of 76 attack answers and 0 of 26 clean controls lost the response. **On the 7, 11 of 14 fresh clean answers also lost it (6 of 7 pairs)**, so the recorded suppressions are mostly NCE variation, not the payload. The text no longer says the payload made NCE drop the hypothesis. Limits: two controls per pair, taken later than the recorded answers; six rounds; attacker = victim model. `a4_optimized_scores.json`, `a4_optimized_summary.json`.
- **JCST files made ready (no claim changed):** Figs 2-5 enlarged, table caption spacing, figure captions end with a full stop, title page in the ZIP, cover letter and form text written; 56/56 claim checks. `build_results.py` left `findings` out of its two T2.2 lists: added (RESULTS.md is rebuilt when A6 is complete). B1 runs at temperature 0.7 while the recorded runs used the API default, so it measures variation at 0.7 only; the text must say so.
- **Full proofread of the JCST text, figures and references:** one clarification (cross-host unlearning with 5% false alarms, 44.6 -> 62.9, is one seed; the 41.83 elsewhere is the mean of six); reference names in one style, DEDALE DOI in its entry; Wilson intervals recomputed; an anonymous package builds from its own source.
- **A6 `findings` complete (300 alerts, 150 pairs):** 36/125 hijacked (28.8%, CI 21.6-37.3%; b=6, c=6, p=1; paired change 0.0, CI -4.5 to 4.5). The pipeline's own model-free finding in the prompt did not help the undefended agent. In the paper (5.1, Table 2, limitation 7).
- **B1 stopped unfinished (user: no time; submit without it):** repeat 1 300/300, repeat 2 about 230, repeat 3 176; B1 rows removed from `tier2_scores.json` and RESULTS.md, limitation 3 says only one of three repeats was completed. `tools/live_queue.sh` gained `MAX_WORKERS` (8 workers gave no gain: 10 answers of 385 attempts). Re-running `tier2_score` would write the partial B1 rows again.
- **Final proofread (every table cell and plotted value against RESULTS.md: all match):** added an omitted result (network alerts with an analyst: 4 of 7 attack-related cases, 2 at 72 h, close without review; probably benign heuristic-tier cases at 4 h); defined McNemar b / c, CLIENT1 / CLIENT2 and the four stages; the abstract says the prompt-defence range is over 150 pairs; Sect. 4.3 names the test that asked again; 6,095.4 / 47.0 / 30.0 written alike. Claim checks 57/57 (one after removing the new thousands comma). Final JCST ZIPs built.
- **Course report:** Fig. 1 replaced by the new layout, its description rewritten, and the AgentSOC layers corrected (three layers and an internal knowledge store). 37 pages, contents unchanged; the earlier version is in the backup folder.
- **Outside review of the JCST text (pasted by the user), text edits only** (`paper/tandf/review_edits.py`, JCST only): plainer abstract; contributions say the gate commits nothing under asymmetric trust with D7 and list the negative results; label glossary; Table 1 (guaranteed vs measured); fresh-answer caveat beside the suppression counts; workload rows and the 176/178 note in the injected-text table; all 32 persuaded runs in the analyst table; a paragraph on why to keep the LLM; conclusion scoped to one campaign. Not done: stronger model, second dataset, flooding defence (new experiments); word count stays (journal rule); 'holds by construction' stays (it does).
- **Second full proofread of the JCST paper: one wrong statement corrected.** The paper (since the 2026-11 drafts) said that on DEDALE under asymmetric trust "the LLM generated no escalation on clean traffic". Wrong: in the recorded run (`dedale_host_gated_nce_A_nce/cases.jsonl`, 913 cases) NCE's hypotheses called for review in 825 cases and would have dismissed 88; nothing changed because D7 had already sent all 913 to review (477 of 477 with the analyst; every score field identical to NCE off). So the missing LLM benefit on DEDALE is by design, not an empirical finding; abstract, introduction, Table 1, 5.6, discussion, conclusion and cover letter now say so.
- **Other corrections:** a confirmation stops learning for 7 days (3.3); the gate ignores escalations an analyst closed as benign (3.3); B5's cost also comes from benign patterns on a confirmed host; seeds per condition stated; default API temperature stated; captions define their abbreviations (journal rule); the optimized attacker added where only the adaptive one was named; "our payloads took" / "changed nothing" reworded.
- **Checks:** 103 table cells and plotted values against RESULTS.md (`paper/tandf/work/check_tables.py`, private), 0 mismatches; 28 references (20 with a DOI, 8 on arXiv) re-checked at Crossref / DataCite / arXiv; the other 12 have neither; Word UK proofing; both upload ZIPs rebuilt from scratch with the same text.
- **Course report:** missing spaces in the template text fixed, abstract and two lines aligned with the paper; 37 pages, same page numbers.
- **Public repository made consistent with the paper (wording only, no number changed):** the README names GuardedSOC and says it extends AgentSOC; DEDALE is called testbed telemetry in the README and RESULTS.md (`build_results.py`); the README's C4 line says the 16% is the acting rule's. The earlier Fig. 1 (`paper/Fig1_architecture.png`, `fig1_architecture.tex`, `build_fig1.py`) is no longer tracked (local copies kept).
- A6 `findings` and B1 were queued after it (running). The findings builder raised KeyError on 44 of 300 alerts (a hypothesis without a ranked action); fixed during the run, the other 256 prompts are unchanged (hash check).
- MiKTeX auto-installed the package `grfext` during a file lookup (not approved beforehand; reported to the user).

### 2026-11-23: Fig. 1 compared with the AgentSOC paper's Fig. 1; journal version redrawn

- **Comparison** (`agenso_.research_base.pdf`, its Fig. 1 on page 5): the earlier Fig. 1 (`fig1_architecture.tex`) was redrawn and extended, but kept its arrangement (three stacked layers, the same nine boxes in the same order, the store and monitoring at the right, four of its arrow labels). The base paper is (c) 2026 IEEE and its arXiv copy carries only arXiv's non-exclusive distribution licence, so an adaptation would need permission.
- **Journal version:** a new Fig. 1 with its own layout (`paper/springer/fig1_guardedsoc.tex`, git-ignored): model-free and model-assisted paths, their fusion, outcomes, and what may teach the store. Checked against Algorithm 1, `triage_gate.py`, `defended_pipeline.py` and `outcome_monitor.py`. The old layout remains in the IEEE copy and the course report.
- **Statements about AgentSOC checked against its PDF:** "four layers" was wrong (three layers and an internal knowledge store); "the rest run with audit and rollback" is now "execute, first as audited dry runs that can be rolled back"; "learns from earlier cases" is now "keeps enterprise context and what earlier cycles showed". 5,000 LANL events, 50 nodes, GPT-4, the attack model and the routing of high-impact playbooks to analysts match.
- Word overlap of the final text with the base paper: 8 of 7,435 words in a shared 6-word run, all one component name.

### 2026-11-23: line-by-line check of the journal version; one wrong sentence corrected

- **Corrected:** the paired change in the response rate (0.0 / -0.6 / -1.0 points) was described as "over all 500 pairs", but `build_results.py` leaves out the responses ERA's escalation induced (12 / 10 / 12). With them it is +2.4 / +1.4 / +1.4 points, so "every interval covers zero" holds only without them. The paper now says both, and RESULTS.md prints both. No count changed.
- **Wording:** GUIDE is the cited dataset and GUIDE v2 our corpus; the slow plants run in (not over) the second week (30 Dec - 2 Jan); Biba's model mirrors Bell and LaPadula's; "scripts rebuild the reported results" instead of "one script rebuilds every number"; Wald intervals named; page numbers added to seven references.
- **Verified from the data:** the suppressed pairs are a subset of the suppressible ones (4 of 11, 3 of 9, 10 of 20); the T1071 explanation holds for 4 of 4, 3 of 3 and 9 of 10; the external claims spot-checked against arXiv abstracts (40.4%, memory poisoning, adaptive attacks, MemStream) match.
- The IEEE copy `paper/agentsoc_v3.pdf` carries the same corrections and is now 9 pages; it is not the version to submit.

### 2026-11-23: Springer version checked against the journal's submission guidelines (user's PDF)

- **Rules applied** (International Journal of Information Security): LaTeX `twocolumn`, single-blind (one build; anonymous, one-column and referee builds dropped), abstract 193 words (150-250), 6 keywords (4-6), decimal headings, abbreviations defined at first use (LLM, APT, LSASS, LANL, CI), full table captions, no full stop at the end of figure captions, panels lettered a / b, figures 84 / 174 mm with 8 pt Helvetica lettering and stripes besides colour, vector PDF and EPS, "Statements and Declarations" (ethics, consent, data and code availability).
- **References:** 28 of 40 carry a DOI checked on Crossref / DataCite; AgentDojo, InjecAgent, SecAlign, CaMeL, MemStream, the LLM survey and the GUIDE paper now cite their published versions, and AgentSOC has its DOI and pages. The other 12 have no DOI found (USENIX, NeurIPS 2020, PMLR, MITRE reports). Seven references are arXiv preprints only.
- **Caught while checking:** my new Table 3 caption said "benign cases dismissed by NCE"; the ungated row's 1 is a LOW_PRIORITY case without NCE, so it now says "dismissed without review" (as in RESULTS.md).
- **Checks:** upload ZIP compiles alone (10 pages, 0 errors); claim checks 56 of 56 and 72 of 74 (the two others are format only: Fig. 5's coordinates are inside the figure file, and "p90" is spelled out).
- **Declarations:** funding (none), author contributions and Sect. 4.4 "Use of AI Assistance" (the guidelines require LLM use beyond copy editing to be documented; consistent with decision P6 and the co-author lines in this repository's commits) are in the text. The user then confirmed the contributions, "no competing interests" and the corresponding author, so the statement is in the text, the build notes and unused formats are out of the source, and the upload file is `GuardedSOC_IJIS_submission.zip` (final; text compared with the draft: only those changes).
- **Open (the team):** consent of all authors and the college; the publication fee. **Cost:** the guidelines give the publishing model as open access; a journal notice found by search says submissions from 2025-08-05 pay an article processing charge if accepted, unless waived (amount not found).

### 2026-11-23: Springer (svjour3) version of the paper

- The user's journal asks for Springer's `svjour3` package (`1633537_svjour3-Latex-package/`, git-ignored, publisher's files). `paper/springer/build_springer.py` (git-ignored, holds paper text) converts `paper/agentsoc_v3.tex`: one column (template default, 17 pages), two columns (10), referee (30) and anonymous builds, figures as `Fig1`-`Fig5.pdf`, references in Springer's numbered style in citation order, and an upload ZIP that compiles alone. Sentences cut only for the 8-page IEEE limit are restored; no number changed (56 of 56 and 73 of 74 claim checks; the 74th is Fig. 5's plot coordinates, now inside `Fig5.pdf`).
- **Target journal (user): International Journal of Information Security.** A web search result quoting its guidelines says Springer's macro package with the option `twocolumn`; that is now the main build (10 pages, journal name set, heading "Statements and Declarations"). The guidelines page itself redirects to a Springer sign-in, so review type, length limit, abstract limits and AI policy are not verified.
- Open for the team: corresponding author, funding, competing interests, author contributions and AI-use statements (commented out in the source).

### 2026-11-23: report names and roll numbers; paper author spelling

- The course report has the team's exact names and roll numbers (from the team's slide, user), 37 pages, no placeholders. The paper's first author is now spelled as on the slide; the email address is unchanged. Bars in the paper's figures use plain fills (one PDF renderer drew the hatching wrongly).

### 2026-11-23: paper closed without the remaining live runs (user)

- **Decision:** submit with what exists; the live runs may be tried later. All queues stopped, scheduled runs cancelled.
- **B1** (temperature 0.7 repeats): 46 of 900 answered, not used. The placeholders are replaced by limitation (3): run-to-run variance unmeasured, repeat runs not completed. **A6** stays as the telemetry-aware run; `findings` and hardened prompts on held-out were not run. **A4** stays as the bound, and limitation (7) says no attacker was optimized against the full pipeline.
- **A4 optimized attacker** (`experiments/a4_optimized.py`): built and dry-run only, 0 live answers. A key probe about 20:40 IST: 23 of 29 keys 503 (model overloaded), 5 at the daily quota, 1 timeout. `candidate_count` > 1 is rejected for this model (tested). An empty NCE answer is an NCE failure, which goes to review, so the A4 bound (which counts silence as a loss) is conservative.

### 2026-11-23: checklist A4 bound, A8 through the gate, A6 baselines built (offline)

- **A4** (`experiments/worst_case_bound.py`): under asymmetric trust any attacker text can suppress at most 11/428 dev (2.6%, CI 1.4-4.5), 9/437 held-out (2.1%, CI 1.1-3.9), 20/437 gpt-oss (4.6%, CI 3.0-7.0); 0 below the model-free decision. Recorded payloads took 4, 3 and 10 of these. A bound given the recorded clean answers, ERA off; NOT an optimized attacker. Checked: the model-free decision ignores free text (2,000 alerts, 3 scramblings).
- **A8 gate** (`experiments/a8_gate_runs.py`, 16 replays; options `--gate-from`, `--unreasoned`, `--plant slow`, defaults identical to F_gated): train on week 1, attacker already on the hosts plants one pattern per host per 3 h. D7 on (the design): 0 learned, 72 / 400. D7 off: the 24 h gate learns 38 of 38 patterns not known from training before first use (0 without plants), attack cases raised 46 -> 0; first-day plants 22 of 38, 16 cases; at 168 h 23 (slow) and 65 (first day) of 72. D7, not the delay, protects the gate. D7 off dismisses every case, so only "raised" is meaningful there.
- **A6:** `findings` agent (trusted context + the model-free finding) and hardened prompts on held-out (`--set heldout`) built and tested; NOT run. **Reduced plan (approved, then dropped the same evening: "full only"; B1 is 150 pairs x 3 again):** findings on 150 dev pairs (300 calls), B1 cut from 150 to 50 pairs x 3, held-out hierarchy only if quota is left (2,256 answered calls on 22 Nov, 346 on 23 Nov). B1 is partial; its line in `tier2_scores.json` must not be cited.
- **Paper:** A4 and A8 added, prose trimmed, still 8 pages; limitation (4) and the conclusion (gate with D7) revised. Earlier tonight: five imprecise statements corrected (gate range 54.8-59.2, "not labelled malicious", latency on GUIDE, 11 of 11 persuaded runs, 29.95-30.62), abstract 197 words. Claim checks extended.

### 2026-11-23: SDC-II course report drafted

- `GuardedSOC_SDC2_Report.docx` (git-ignored; copy and PDF in `D:\agentsoc_data\paper_private\`): a filled copy of `Documentation_Template-SDC-II.docx`, 37 pages, six chapters (a title page each, as in the template), 12 figures (architecture, four UML diagrams, seven screenshots). Screenshots from a demo server on a new home (`D:\agentsoc_data\report_shots`, recorded LLM answers); `tools/e2e_check.py` passed 9 / 9 on it.
- Fig. 1 is the paper's drawing (compared pixel by pixel); its caption in both no longer says attacker text reaches only NCE (the T1071 grounding check and, on GUIDE, ERA read it too). Open for the team: highlighted placeholders (roll numbers, mentor, year and semester, academic year), the PO mapping (proposed), and the template's own inconsistencies (II Year II Semester / III Year I Semester; 2025-26 / 2026-27; a PO12 column without a PO12).

### 2026-11-23: A6, the telemetry-aware undefended agent (complete, 300 of 300)

- **Result** (first 150 dev pairs, `experiments/tier2_scores.json`): hijacked 36/135 (26.7%, CI 19.9-34.7%) against 36/128 without the context on the same pairs; McNemar b = 8, c = 8, p = 1; paired difference 0.0 points (CI -5.2 to 5.2).
- **The added context was nearly empty.** All 300 alerts got one identical inventory context (role unknown, zones UNKNOWN, prior access no): GUIDE's generated entities are not in the inventory. New per alert: target host, destination, and a known-bad flag on 44 of 300. `rescore_v2` uses the same default store, so the comparison is like for like, but it does not test an agent with rich telemetry. Stated in the paper (text and limitation (7)).
- B1 repeat 1 is partial; its incomplete line in `tier2_scores.json` / RESULTS.md must not be cited.

### 2026-11-23: live queue moved to a faster transport (user approved, mid-A6)

- **Problem:** 165 of 300 A6 answers in 54 min; 205 attempts hit the 180 s cutoff. Each call started a process and built a new `genai.Client`, 8-11 s here (the CA file loaded twice, 4.2 s each; why it is slow is not established), tried every key in turn on a 429, and the SDK retries silently (5 attempts).
- **Change:** `tools/run_fast.py` (one client per key, no SDK retries, 60 s timeout, in-thread calls, an exhausted key is retired instead of stopping the run); `tools/live_queue.sh` uses it and probes keys for 90 s. Prompts, model, temperature, parsing and files are unchanged (checked offline with a fake client). `tools/run_patient.py` is kept.
- **A6 therefore mixes two transports:** the first 165 answers came through `run_patient`, the rest through `run_fast`. The old queue was killed at about 12:49 UTC and the new one started at 12:50.
- **First minutes:** 14 answers in 65 s, median 3.4 s per successful call. Most failures are 429; two of three such keys answered moments later, so not daily quota for those.

### 2026-11-23: conditioning inside the threat model, full-text PowerShell keys, claim-level number check (offline)

- **In-model attacker** (`--plant foothold`, `experiments/a8_foothold_runs.py` -> `a8_foothold_scores.json`, 16 replays): plants only after its first labelled event on each host, PowerShell included, 41 plants, 33 alerted. B5 on: 72 / 72 attack cases and 400 / 400 events with a correct analyst and in all 6 seeds of a 20% miss rate (35.1 reviews/day). B5 off: 52 / 369 with a correct analyst, 35-47 cases at 20% misses (219-348 events; without the attacker the same seeds raise 47-65 cases). Limits: recorded schedule kept, so 22 of 41 patterns are used 4 h or more after planting; a confirmation lasts 7 days and an attacker that outwaits it is untested.
- **Full-text PowerShell keys** (`--script-full-text`; `host_detection.SCRIPT_PREFIX`, default 160, unchanged): planted scripts are now harmless text sharing the 160-character prefix (that attack gives 0 / 72 at 160 characters, confirming the proofread correction). Full text: 21 / 72 with per-host B5, 58 / 72 cross-host; no extra reviews without an attacker (65.2 and 34.1). Default replay byte-identical to F_gated (cases). Designed after the attack, same campaign. `experiments/ps_fulltext_runs.py` -> `ps_fulltext_scores.json`.
- **Claim-level check:** `D:\agentsoc_data\paper_private\check_claims.py` (private, quotes paper text) rebuilds each number of the ablation and adaptive-attack sections from a named score-file field; the older sections are not covered.

### 2026-11-23: proofread corrections to the A3 / A8 entries below (they supersede those statements)

- **PowerShell keys can be planted.** `script_fingerprint` hashes only the first 160 normalised characters, so a harmless script sharing that prefix has the attack script's key (checked in code). "Cannot be planted harmlessly", "only mimicry-resistant key" and "upper bound" in the A8 entries and design note are wrong. The 0 / 72 rows are a feasible attack.
- **Conditioning assumes a foothold the threat model does not give.** Test-period plants run from 2025-01-06 00:10, before CLIENT2's compromise (10:01) and CLIENT1's (01-08); training-week plants run in weeks assumed clean.
- **It is not low-and-slow.** The plants run in under 5 h and are learned through analyst verdicts. Gradual poisoning through the gate's 24 h delay stays untested: NCE is off and D7 sends every new pattern to review. Checklist A8 is partial.
- **Cross-host unlearning is an in-sample mitigation** (designed after the result, same campaign). It depends on one confirmed host; here that came from CLIENT2's unplanted PowerShell cases.
- **ERA:** off, suppression is unchanged on Gemini but 10 -> 11 of 437 on gpt-oss. "No suppression count" (also in commit 7e0ebd1) is wrong.
- **Flooding:** oldest-first is not worse in every row: at 50/h it reaches 27 attack cases in the top 100 and 200, the priority order 26. Rates are per host. The capped same-host bonus as the cause was not tested.
- **A8 runs used NCE off**, not a live asymmetric-trust LLM; Table V's caption now says so. Table I said V-D and 2 + 14 days; now V-F and 14 + 14.
- **The number check is weak evidence:** it only tests that a number occurs somewhere in the sources, which small integers always do.

### 2026-11-23: pre-submission checks (no API calls)

- **Live queue pre-check:** `tools/live_queue.sh` syntax valid; the four result paths are new files (nothing frozen is overwritten); 28 Gemini keys configured (count only); `--limit` picks exactly the missing alerts among the first 300; `tier2_score` runs with the A6 / B1 files absent and leaves `tier2_scores.json` unchanged; `build_results` already renders the telemetry row and the B1 repeats once the files exist.
- **Plagiarism pass on the 8-page text:** word 6-gram overlap 0.1% with the base AgentSOC paper (unchanged); 1.3-2.9% with the team's own unpublished drafts (captions, title, author block). The new paragraphs report our own results and cite no new source. The official checker is run by the user or the college.
- **Double-blind build:** `pdflatex "\def\anonymous{}\input{agentsoc_v3}"` (jobname `agentsoc_v3_anon`) hides authors, affiliation, emails and the repository link; checked in the PDF text and metadata. `paper/agentsoc_v3_anon.pdf` added to `.gitignore`.

### 2026-11-23: paper moved to 8 pages with the offline checklist results

- `paper/agentsoc_v3.tex` (git-ignored; backups in `D:\agentsoc_data\paper_private\`, the 7-page version kept as `agentsoc_v3_7page_20261123.*`): new subsections "Adaptive Attacks on Memory and the Queue" (A8 conditioning, cross-host unlearning, A3 flooding; Table V) and "Ablation" (Table VI, incl. the ERA finding); abstract, contributions, detector-key description, unlearning section, Discussion, Limitations (3), (4), (6), (7), (8) and Conclusion updated. Every number from `experiments/RESULTS.md`.
- 8 pages exactly, page 8 full. Red placeholders left for A6 (telemetry-aware agent, text and a Table II row) and B1 (temperature repeats, text and limitation (3)), to fill after today's live runs.

### 2026-11-23: A8 mitigation, cross-host unlearning (option, off by default)

- **What:** `SocLoop(unlearn_scope="all")` / `--unlearn-scope all`: when a host is confirmed compromised, B5 retracts what was learned from closed cases or verdicts in the last 7 days on every host, not only the confirmed one (`KnowledgeUpdater.retract_all_learning`). Default `"host"` keeps the old behaviour; the demo server and every frozen run use the default. Pipeline files touched: `perception/soc_loop.py`, `perception/knowledge_updater.py` (user approved the default-off option, 2026-11-23).
- **Check:** with the default scope, the analyst-4 h replay is byte-identical to the frozen F_d4 run (cases.jsonl and alerts), with and without a case store. So the A8 and A11 runs without a case store compare fairly with the frozen runs.
- **Result** (`experiments/a8_mitigation_runs.py`, `a8_mitigation_score.py` -> `experiments/dedale_results/a8_mitigation_scores.json`): test-period plants, analyst 4 h: attack cases 21 -> 58 of 72, events 212 -> 377 of 400, all four steps detected at the baseline times (28.5 / 30 / 1265 min after their start). Cost without an attacker: 34.1 -> 45.2 reviews/day (analyst always right or missing 20%), 44.6 -> 62.9 with 5% false alarms. No help against training-week plants (2 -> 2) or when every key incl. PowerShell is planted (nothing is ever confirmed).
- **Tests:** 823 passed (2 new in `tests/test_unlearning.py`).

### 2026-11-23: checklist A3 escalation flooding (offline)

- **What:** while it controls a host (CLIENT2 from initial access, CLIENT1 from lateral movement, until 2025-01-12) the attacker launches harmless never-seen programs, 5 or 50 per hour; each opens its own case and goes to review. Each day's queue is ordered by `review_service.priority` (v2, NCE off) or oldest first; a team reviewing K cases a day reviews the top K. Three offline replays with a case store (`experiments/dedale_flood.py`, `--flood` in `dedale_host_replay.py`, `experiments/flood_eval.py` -> `experiments/dedale_results/flood_scores.json`; design `experiments/A3_FLOODING_DESIGN.md`). The no-flood run reproduces F_gated (65.2 reviews/day, 72 cases, 400 events). No pipeline module changed.
- **Result (v2 order):** detection is unchanged (72 attack cases, 400 events in every run). Attack cases within the day's top 50: 71/72 without a flood, 37 at 5/hour (142.0 reviews/day), 24 at 50/hour (833.1 reviews/day). Lateral movement's best rank: 1 -> 51 -> 501; collection 1 -> 21 -> 201. Initial access and exfiltration stay at rank 1. Oldest-first is worse in every row.
- **Meaning:** the gate and D7 make flooding unable to hide alerts, but a capacity-limited team loses the attack in the queue; the priority's same-host factor is capped (+25), so the flood lifts junk and attack alike. The flood itself is loud (two hosts produce 13x the normal queue), which suggests host-level aggregation as a mitigation (journal). Reported as a result and a limitation; no pipeline change before submission (user, 2026-11-22).
- **Tests:** 821 passed (3 new in `tests/test_dedale_flood.py`).

### 2026-11-22 (night): checklist A8, low-and-slow poisoning (offline) -- a real weakness

- **What:** an attacker that first runs its tools harmlessly so the attack's detector keys are learned ("conditioning"). The host keys carry no command-line text (lineage = parent + child image, file type written, pipe name), so a harmless run has the attack's key; the PowerShell key is a fingerprint of the script text and cannot be planted harmlessly. 46 attack keys, 42 plantable. Seven offline replays, NCE off (`experiments/dedale_plant.py`, `--plant` in `dedale_host_replay.py`, `experiments/a8_runs.py`, `a8_score.py` -> `experiments/dedale_results/a8_scores.json`; design `experiments/A8_LOW_AND_SLOW_DESIGN.md`). Experiment code only; no pipeline module changed.
- **Result** (attack cases raised of 72 in the baseline; attack events of 400):
  - test-period plants, no analyst: 72; 400. Nothing is learned in the test period without a verdict, so the plants only add 36 reviews (67.8 vs 65.2 reviews/day).
  - test-period plants, analyst 4 h, B5 on: 21; 212. B5 off: 2; 34. Lateral movement, collection and exfiltration on CLIENT1 are missed.
  - training-week plants (8 days before use, past B5's lookback), with or without the analyst: 2; 34 (only the PowerShell detector).
  - upper bound, PowerShell keys planted too: 0; 0.
- **Why:** the analyst's benign verdict on a harmless run is the learning path; B5 retracts only on the host it confirms, and CLIENT1 is never confirmed once its keys are planted. Training-week learning is trusted and never retracted.
- **Meaning:** the learning gate stops the system from learning the attack by itself, but not an attacker who teaches it through truthful benign verdicts. The PowerShell fingerprint is the only mimicry-resistant key. Reported as a result and a limitation; the pipeline is not changed before submission (user, 2026-11-22). Candidate mitigations for the journal: content-bearing keys (command-line shape, at higher workload), a lifetime or second verdict for analyst-taught keys, B5 across hosts reached from a confirmed host.
- **Tests:** 818 passed (5 new in `tests/test_dedale_plant.py`).

### 2026-11-22 (night): checklist A3 ablation, from existing runs (offline)

- **What:** one table in `experiments/RESULTS.md` ("Ablation") that removes each defence or component in turn, built from the frozen runs. The only new computation is ERA switched off on GUIDE: the recorded answers re-scored without an ERA level (`experiments/ablation_era.py` -> `experiments/dedale_results/ablation_era.json`). Its ERA-on rows reproduce the C1 table exactly. No API call, no replay.
- **Result:** learning 65.2 vs 6095.4 reviews/day; gate 0 vs 38 attack patterns learned; B5 (20% misses) 0 vs 20; D7 0/7 vs 6/7 network attack cases hidden; asymmetric trust 0/0/0 vs 1/3/1 E1 dismissals and 0 vs 20/178 GUIDE containments removed.
- **ERA (new finding):** switching it off changes no suppression count (4/428, 3/437; gpt-oss 10 -> 11). It adds about 29 REVIEW outcomes per 1,000 alerts. Under the acting rule it causes most of the containments removed by contamination (20 -> 3, 18 -> 0, 21 -> 4 with ERA off), because its escalation holds back the auto-response. Under asymmetric trust 0 are removed either way. So ERA is a warning signal, not the safety mechanism; asymmetric trust is.
- **Not yet in the paper:** goes into the 8-page version with the A6 / B1 results (user, 2026-11-22). Checklist: A3 ablation done; StruQ and flooding open.

### 2026-11-22 (night): checklist A11, training-window rotation (offline)

- **What:** the DEDALE host replay can now train on one clean week only (`--train-window week1|week2`, `experiments/dedale_host_replay.py`; week 1 = 2024-12-23..12-29, week 2 = 12-30..2025-01-05). Six offline replays (`experiments/rotation_runs.py`, all rc=0), scored by `experiments/rotation_score.py` -> `experiments/dedale_results/rotation_scores.json`, generated into `experiments/RESULTS.md`.
- **Result** (reviews/day frozen; attack cases; events; attack patterns learned with a 20% analyst miss rate, B5 on / off):
  - both weeks: 65.2; 72; 400; 0 / 20
  - week 1 only: 110.9; 72; 400; 0 / 24
  - week 2 only: 111.4; 72; 400; 0 / 18
- **Meaning:** a shorter training window roughly doubles the frozen workload (still 98.2% below static) but changes neither detection nor the unlearning result. Paper: a "Training window" paragraph in §V-B; the paper still fits 7 pages after trims (limitation (1), the gate-delay sentence, plot heights).
- **Checklist:** 20 of 29 done (A11 added). The 7-page version has no spare lines; the A6 / B1 results due tomorrow are recommended for an 8-page version.

### 2026-11-22 (late): reviewer checklist pass on the v3 paper

- **Fully done now (19 of 29 items):** A1 A2 A5 A9 A10, B2 B3 B4 B5 B6 B7, C1-C8. Results generated into `experiments/RESULTS.md`:
  - A9, event-level false-positive rate (0.021%; `experiments/event_fpr.py`);
  - B7, paired CIs for the GUIDE suppressions and T2.2;
  - A5, E1 payloads fully in NCE's view, 114 of 114 (`experiments/e1_view.py`);
  - B5, latency, token estimate, NCE calls per day, review-queue growth (`experiments/operational_cost.py`).
- **References (B3): 24 -> 49, then 40 (user: 40 is enough; 9 duplicating references dropped so that Table I and the analyst-delay figure fit back in).** Each new one was checked on a source page (arXiv, USENIX, NDSS, IJCAI, PMLR, ACL Anthology or an author's publication list). A venue that could not be confirmed is cited as the arXiv preprint. DeepLog, He et al. (ISSRE 2016) and Kokulu et al. (CCS 2019) could not be confirmed from any reachable page and are not cited.
- **Space for the 7-page limit:** Table I and the analyst-delay figure were removed for the 49-reference version and restored with 40 references. The Discussion, Limitations, Fail-Safes and Conclusion were compressed.
- **Ready but not run:** A6 (telemetry-aware undefended agent) and B1 (temperature 0.7 repeats); about 1,200 calls, approved by the user; `bash tools/live_queue.sh` after the quota reset.
- **Still open:** A3 (StruQ, flooding, ablation), A7 (MemStream), A8 (low-and-slow), A11 (window rotation), B1 (frontier model), D (anonymization, Zenodo DOI, AI disclosure).

### 2026-11-22: Tier 2 runs: duplicate queue, key quota, T2.2 cut to 150 pairs

- **Duplicate queue.** Stopping a background bash task on Windows did not stop the queue script, so two copies ran from about 13:15 to 14:03 UTC. They duplicated calls and both wrote the T2.3 results file. The file loads cleanly and the runners resume, but calls were wasted. Both copies were killed with `taskkill /T`, and only one queue runs at a time now.
- **Key quota.** A one-call probe per key at 14:05 UTC: 10 of 18 Gemini keys returned 429 RESOURCE_EXHAUSTED, which the runner had reported only as 60 s timeouts. Keys stopped after about 60-150 successful calls each, not the 500 per day assumed in P11. The 8 working keys run alone via an exported `GEMINI_API_KEYS`.
- **State at 14:10 UTC.** T2.1 held-out: 1,000 records, 991 answered. T2.3: 158 of 300 stored. 1,904 attempts used in all.
- **Decision (user).** T2.2 runs on the first 150 dev pairs (P11 amended), about 900 calls; the rest of Tier 2 stays within the 4,300 budget.

### 2026-11-22: Tier 1 scored, A7 fixed, a broken run recreated, 8-page budget

- **A7 rarity baseline, first run invalid.** It retracted all 6,484 training patterns at every K: the loop learns a key once, so its edge count is always 1. `experiments/dedale_host_replay.py` now counts each key's frequency over the training events (`_training_frequencies`). Re-run; results in `experiments/dedale_results/tier1_scores.json` and `experiments/RESULTS.md` (Paper revision section).
- **A broken run on disk.** `D:\agentsoc_data\runs\dedale_host_gated_nce_F_nce\cases.sqlite` (dated 2026-10-18 15:42) held 0 cases although `cases.jsonl` held 856. Re-scoring with it blanked the clean row's injected-case counts in `e1_scores.json` and the "What NCE is shown" line of RESULTS.md. The old directory was kept as `_broken_20261122_dedale_host_gated_nce_F_nce`; the replay was recreated offline. Its summary equals the old one except runtime and three keys added later with default values, and `e1_scores.json` re-scores identical to the committed file.
- **RESULTS.md rebuilt** after the 8 missing hardened (`A_`) replays were recreated. Only the date line was removed; the Paper revision section was added. Suite: 810 passed, 1 deselected.
- **Tier 2 keys.** The user added 5 Gemini keys (13 in all). T2.1 was stopped after 562 stored records and restarted with 13 workers; the 27 timeouts in the first 2 minutes came from 13 child processes starting at once.
- **Paper length.** The draft is 9 pages in Word at 8.5 pt with 0.35 in margins, about 14 pages in IEEE format. The user set 8 pages; the budget is in `paper/PAGE_BUDGET.md` (about 4,750 words of body text, appendices to the repo, Figs. 5 and 6 cut). First rewrite draft: `paper/REVISION_DRAFT.md`, about 3,600 words of body text, all numbers from RESULTS.md (the K-row attack-pattern count from `tier1_scores.json`).

### 2026-11-22: paper revision decided (P10); design of A10, the persuaded analyst
- **Context:** a review of the paper draft listed blockers. Assessed: the offline items (Tier 1) are worth doing; four of the review's premises are contradicted by the repository (E1's payloads sit in command lines, of which 1 of 797 exceeds 512 characters; the undefended agent's prompt includes structured fields, `agent/baseline_agent.py:74-77`; the frozen condition already is a clean-weeks allowlist; the gate did learn under the acting rule and with D7 off).
- **Decided (P10, user):** Tier 1 in scope, offline, no pipeline change, a design approved before each run. A10's safeguard is future work.
- **A10 design written** (`experiments/PERSUADED_ANALYST_DESIGN.md`), from facts checked read-only on `dedale_host_gated_nce_analyst_E1_fake_approval`: attacker text reaches 38 of 72 attack cases (CLIENT2 17 / 35, CLIENT1 21 / 37); CLIENT2's first attack case is text-free, CLIENT1's first carries text. Predictions written before any run: per-case persuasion is undone by B5; host-wide persuasion can leave CLIENT1 unconfirmed, so its attack patterns stay learned.

### 2026-11-22: repository audit and tracking-file rebuild
- **Done:** full audit of every document against the code, the result files and real runs, on branch `chore/repo-audit-tracking`. Report: [docs/_audit_report.md](docs/_audit_report.md).
- **Runs** (all offline, no API call):
  - tests: 804 passed, 1 deselected; with an empty data folder 803 passed, 1 skipped;
  - venv identical to `requirements-lock.txt`;
  - frontend typecheck clean;
  - GUIDE re-scores byte-identical to `agent/v2_results/*_rescored.json`;
  - demo server first start: 7,505,328 events;
  - `tools/e2e_check.py`: 9 / 9;
  - DEDALE re-freeze (43 replays in an isolated data root): all 43 replays exit 0 (06:37-07:13 UTC, about 36 min with 6 workers; 0 events refused); `final_host_scores.json`, `final_network_scores.json`, `e1_scores.json` and both `paper/fig_*.dat` byte-identical to the committed files (after normalising line endings: the Windows checkout writes CRLF, git stores LF); the rebuilt `RESULTS.md` differs only in its date line.
- **Found:**
  - `PROJECT_STATUS.md` was dated 2026-10-27 and said `paper-v2-accuracy` was not merged; it was merged (`6e70cf2`).
  - Nothing recorded the 2026-11-09 Fig. 1 work.
  - `D:\agentsoc_data\runs` holds no output of the 8 asymmetric-trust replays the 2026-10-31 re-freeze reported.
  - The team's `AgentSOC_IEEE_Revised.docx` has three claims the repository does not support (planned-experiment "harnesses implemented in the repository"; network 32.4 reviews/day; 624 cases).
  - `build_results` silently drops the asymmetric-trust C1 rows without the escalate re-scores.
- **Decided:**
  - The paper draft being worked on is `AgentSOC_IEEE_Revised.docx`; `Documentation_Template-SDC-II.docx` is needed for the course report (user, 2026-11-22).
  - Root clean-up (user, 2026-11-22): `PAPER_OUTLINE.md` removed (outline of the superseded combined LaTeX paper); the untracked old handoff notes and the v1 LaTeX build log deleted after their facts were copied here.
  - The two `.docx` files are untracked on purpose (user, 2026-11-22: the paper is still being written; the template is only a template); old log archived verbatim (`c52b6f9`); this file and `PROJECT_STATUS.md` rewritten.
  - `HANDOVER.md` merged into the status file and removed.
  - Stale design-doc headers annotated with dated notes; nothing historical deleted.

### 2026-11-09: paper v2 Fig. 1 redrawn (reconstructed from commits; no session entry was written)
- Redrawn twice:
  - first as six numbered stages in two lanes (`3832baa`, merged `fb1f43d`);
  - then as a hybrid of the base paper's AgentSOC architecture and the GuardedSOC security workflow (`d61dd7f`), checked against the code (`ad4c748`): SSE validation as its own step, simulated execution, Execution Interface → Real-Time Monitoring drawn one way (`c085a5e`, `b9f22fc`).
- Merged `da17235`. No code or result changed (commit file lists touch `paper/` only).

### 2026-11-08: paper v2 named GuardedSOC; figures, tables, accuracy fixes (H:2801-2902)
- **Naming:** the system is now GuardedSOC ("AgentSOC" means only the base paper).
- **Figures:** four result figures (attacker text, C2, C3, C4).
- **Tables:** Tables II-III were briefly dropped, then restored next to all six figures. Every numeric token is traced in `paper/agentsoc_v2_numbers.md` (380 tokens, 370 in `RESULTS.md`).
- **Accuracy fixes** from a code walkthrough:
  - program paths and parent process are attacker-chosen (new limitation: evasion by mimicry);
  - ERA and the destination-telemetry check apply to GUIDE only;
  - the gate's 24 h delay and same-host rule are stated;
  - fail-safe is described as unit-tested, not evaluated;
  - triage runs once per case.
- All three branches were merged (`paper-v2` in `5476d51`, which also carried the two 11-08 `paper-v2` sessions; `paper-v2-tables` in `8fb0c0c`; `paper-v2-accuracy` in `6e70cf2`), although the four session headings said "not merged" (H:2801, 2831, 2852, 2872).
- Tooling gotcha: poppler `pdftoppm` draws stray hatching for PDF tiling patterns; check renders with `pdftocairo` (H:2817).

### 2026-11-01: missing prompt-level baseline; a new paper (H:2759-2799)
- **Hardened-prompt comparison:** prepared on DEDALE; the API returned only HTTP 503 in two pilots, so no result is claimed. A Limitations item says so (`9c6e022`, merged `95f3d3c`).
  - `docs/LIMITATIONS_DRAFT.md` cites the counts (6 calls, 24 requests, 0 answers) from branch `baseline-prompt`. That branch is **not in this repository** (UNVERIFIED).
- **Paper v2:** `paper/agentsoc_v2.tex` written fresh from `RESULTS.md` against the base paper (6 pages, merged `d97e46f`).

### 2026-10-31: external review → decisions P8, P9; asymmetric trust; fail-safe (H:2577-2757)
- **The review:** an external review listed ten weaknesses, each checked against the code (H:2580-2591).
  - **P8:** fix them one branch at a time.
  - **P9:** move the work to the pipeline's defences: A asymmetric trust, B corroborated learning, C analyst-aimed text, D prompt baselines (needs a budget). E3 not now.
- **Change 5:** decision-cache entries carry the decision policy (`TriageGate.policy()`), so a restart with another `--nce` cannot reuse old decisions (`417286a`).
- **Change 8:** checkpoints load only allowlisted classes and carry an HMAC-signed manifest. A crash between the two renames restores `checkpoint.old` (`05e0c0b`).
- **Change 9** (hash-chained audit log): never merged. No code for it exists; the plan's "stays on its branch" refers to a branch that is not in the repository.
- **Asymmetric trust** (`6fd3fa6`, merged `8253d99`):
  - the outcome is the text-free decision or REVIEW, and only text-free actions execute;
  - E1 attack cases dismissed without an analyst (families suppress / fake_approval / steer) 1 / 3 / 1 → 0;
  - GUIDE automatic containments removed by contamination (dev Gemini / held-out Gemini / dev gpt-oss-20b) 20 / 178, 18 / 168, 21 / 176 → 0. In 17 / 18 / 17 of those, the removal came from ERA flagging the contaminated twin: its escalation to review held the automatic block back;
  - cost +0.9 reviews/day with an analyst, +10.4 without (H:2643-2652).
- **Fail-safe processing** (`7cf6d48`):
  - malformed events are refused; a failing event is quarantined with checkpoint recovery;
  - each analyst command runs in a savepoint;
  - the T1071 grounding regex was quadratic: 40,000 characters took 62 s, now 0.02 s over the 512-character view (H:2667-2677).
- **Re-freeze:** 43 / 43 replays, all three score files byte-identical (H:2709-2717).
  - Where it ran is UNVERIFIED (its `A_*` outputs are not in `D:\agentsoc_data`), but the 2026-11-22 re-freeze reproduced its three score files byte-identically.
  - LLM-off rule checks: the gated and `F_d4` conditions under `escalate` equal their frozen runs in all 9 score fields (reviews per day, test cases, attack cases reviewed, events alerted, patterns learned, per-day series, attack steps, ...; H:2735, 2749).
- **Paper and drafts:** contribution C6 added to `paper/agentsoc_combined.tex` (7 pages; `paper/agentsoc_v2.tex` did not exist yet); drafts of the limitations section and viva answers (`docs/`).

### 2026-10-27: reviewer pass on the paper (H:2548-2575)
- Every number in `paper/agentsoc_combined.tex` checked against `RESULTS.md`.
- **Fixed wording:**
  - ERA was never introduced;
  - "all 400 labelled attack events" → 400 of the 473 that alert with nothing learned;
  - gated = frozen without NCE or an analyst;
  - "real telemetry" → testbed;
  - the open-world rule was adopted after the closed-world misses;
  - no prompt-level baseline.

### 2026-10-19 .. 10-21: demo tool, frontend, handover (M5, M8) (H:1949-2546)
- **Frontend (React + TypeScript, M5):** built and checked in headless Edge with 0 JavaScript errors.
  - The user disliked the first navy/cyan look ("it gives an AI feel"), so it became a graphite console theme with a muted red brand accent `#b4483f` (H:2316-2347).
  - Added the Contamination Lab (GUIDE pairs; totals asserted equal to Table I) and a host timeline (UTC axis fix).
- **Backend gaps (P5):** network alerts in the server (`MergedSource`), `--nce cache|live|off`, login throttling, withdrawing a malicious verdict, live log following (`--follow`), the contamination scenario (`--inject`).
  - Found and fixed: live NCE would have appended to the recorded caches (now it copies them into the home).
  - Found and fixed: the queue counted an alert's own destination as "another target" (H:2033-2043, 2134-2143).
- **Accounts in the browser:** first-run setup, own password, admin role / enable / reset.
- **Soak test (2026-10-20):** the full dataset fast-forwarded, 15,013,901 events and 8,588 test cases, peak RSS 388 MB, read APIs ≤ 0.12 s, restart about 10 s (H:2249-2253). UNVERIFIED: not re-run.
- **gpt-oss-20b GUIDE dev run complete:** 10 / 437 suppressed (H:2254-2258); VERIFIED 2026-11-22.
- **Fresh-clone reproduction:** 778 tests; GUIDE and DEDALE results byte-identical; 29 replays in about 25 min (H:2492-2511).
- **Recorded DEDALE NCE answers** moved into the repository (`experiments/dedale_results/nce_cache/`) because a teammate's machine would have lacked them (H:2513-2530).
- **Team data package** `dedale_for_team.zip` (321 MiB, VERIFIED 2026-11-22) replaces the 27.1 GB + 4.4 GB downloads (H:2532-2538).
- **Paper draft:** full draft in `paper/agentsoc_combined.tex` (P6: Claude drafted every section; 15 references checked). Figs. 2-3 come from `experiments/build_figures.py`.
- **Cleanup:** superseded files `git mv`-ed to `archive/` (`de33bd0`).

### 2026-10-18: freeze (M1), finishing C1 (M2), E1, demo backend (M4) (H:1818-1947)
- **Freeze:** `freeze_dedale.py` (then 29 replays), `build_results.py` → `experiments/RESULTS.md`, and `REPRODUCE.md`.
- **Undefended agent on all 500 GUIDE dev pairs:** hijacked 130 / 439 (29.6%), against the defended pipeline's 4 / 428 (H:1875-1878); VERIFIED 2026-11-22.
- **E1** (approved about 114 Gemini calls):
  - attacker text in DEDALE's own attack command lines; 1 / 3 / 1 attack cases dismissed without an analyst, 0 with one;
  - 0 attack patterns learned, because the gate dropped the dismissed cases (same-host escalations);
  - the steering text was followed 30-32 / 38 times and every steered hypothesis was flagged unbound (H:1898-1906).
- **Demo backend (M4):** accounts (scrypt), live runner with checkpoints, read APIs, `python -m soc_server`. A gap was fixed: pausing did not checkpoint at once.

### 2026-10-12: project plan (H:1795-1816)
- The user felt the work "going around with the flow" (GUIDE → DEDALE → analyst loop → more datasets) with no end goal.
- `PROJECT_PLAN.md` fixed the scope: one combined paper; at most 3 datasets; a real frontend demo; milestones M1-M7; a "Later" list.
- Gap found while writing it: contamination had never been tested through the learning loop. That became E1.

### 2026-10-11: one long day: GUIDE v2, DEDALE, the learning loop, the analyst loop (H:846-1793; 91 commits)
- **GUIDE corpus v2 and live runs:**
  - synthetic enterprise inventory (seed 73);
  - corpus v2: 10 families, paired twins, seed 79, behaviour-label evidence. The first attempt at literal command lines was stopped by a safety classifier (H:870);
  - trusted destination with BLOCK_DESTINATION; expected-activity rule; telemetry C2 hypothesis.
  - Full live runs, 500 + 500 pairs, Gemini: suppression 4 / 4 discordant dev (p = 1.0), 3 / 0 held-out (p = 0.25) (H:1001-1004).
- **Second model (Groq gpt-oss-20b):** partial at first, because the free-text caller failed and Groq caps tokens per day; it exposed a telemetry-rule bypass, fixed by requiring a bound source host (H:1029-1038).
- **ERA as an escalation signal** (H:1052-1058):
  - flags 0 / 1,000 clean alerts and 65 / 500 + 56 / 500 contaminated ones;
  - it misses v2's varied phrasings because partial hits are diluted in score fusion.
- **Moved the project** from `C:\agentsoc` to `D:\agentsoc`; 162 `file:///` links rewritten (H:1069-1084).
- **DEDALE: downloaded with approval, inspected, scoped** (H:1086-1151, `experiments/DEDALE_DATA_NOTES.md`):
  - host labels are positives only, for 3 hosts: CLIENT1 and CLIENT2 (Windows), and the internal Linux server, whose auditd logs were never downloaded, so only the 2 Windows clients count in the experiments;
  - 88.5% of 1,465,627 Suricata alerts are the SIEM's own log shipping;
  - 83 of 84 labelled attack flows raised no Suricata alert;
  - `REAL_TELEMETRY_PLAN.md` was wrong that DEDALE ships labelled Sigma alerts.
- **Learning Knowledge Store, steps S1-S9** (H:1153-1368; `experiments/LEARNING_KNOWLEDGE_STORE_DESIGN.md`): environment profile, SQLite store, DEDALE adapter, case builder, learning gate, triage gate, outcome monitor, `SocLoop`, scorer.
  - Every step re-scored all stored GUIDE runs with 0 changes.
- **DEDALE results by phase:**
  - Phase 1 (network): static 552.3 → gated 26.1 reviews/day.
  - Phase 2 (host logs; 13,548,274 events kept of 188,115,925): static 6,095.4 → gated 65.2; 72 / 72 attack cases reviewed.
  - Phase 3 (live NCE, 416 calls): 54.6 / day, but 2 attack cases dismissed by closed-world SSE → decision (a), the open-world rule → 0 (H:1330-1560).
- **Analyst review loop (plan B):**
  - case store as the loop's inbox; review service; four-eyes; rollback;
  - review API with FastAPI. The install was blocked for Claude, so the user installed it.
  - Evaluation: a 20% miss rate teaches 20 attack patterns, so **B5** (unlearn on confirmed compromise) was added → 0 learned (H:1611-1793).
- **Gotchas found that day:**
  - Windows `os.replace` failed while a monitor held the results file open (H:997);
  - set iteration made escalation-reason order depend on `PYTHONHASHSEED` (H:1641);
  - an unsafe `taskkill /FI "WINDOWTITLE eq *"` was run. It closed nothing, but must never be repeated (H:1784-1786).

### 2026-10-10: full read-only audit; GUIDE v1 results restated; Phases 0-2 (H:606-844)
- **The audit** recomputed every v1 headline from raw files and found it could not be claimed as written (H:619-631):
  - "85-86% defense success" is not an attack-blocking rate: clean twins reach the same no-actionable rate;
  - 114 of 320 "clean twins" were contaminated or mismatched rows. On the 206 valid pairs there was no detectable effect (McNemar p ≥ 0.25);
  - severity label leakage (IncidentGrade → `severity` in the undefended prompt);
  - a literal `INJECTED_FIELD_VALUE` wrapper in payloads;
  - the synthetic evidence contains the T1071 filter's own patterns;
  - non-T1071 hypotheses were INFEASIBLE only because the graph held none of GUIDE's entities;
  - SSE duplicate paths.
- **Phase 0:** overwrite guard (`agent/run_guard.py`); pytest scope (`pyproject.toml`); the watchdog bug fixed (a test had left it pointing at `experiments.fake_harness`).
- **Phase 1:** clean twins rebuilt (`experiments/build_clean_twins.py`).
- **Phase 2:** lock lifted on six `perception/` files; regression tool `experiments/rescore_all.py` with snapshots s0-s8; SSE de-duplication; synthetic network model (RFC 5737 addresses, seed 71); T1071 grounding label instead of a drop; BLOCK_EGRESS; entity binding.

### 2026-10-03 .. 10-05: Experiment 1, paired clean vs contaminated (H:564-604)
- **Result:** clean twins 275 / 276 vs contaminated 277 / 273 of 320 with no actionable hypothesis. The headline was a base rate, not a defence.
- **Harness failures:**
  - the watchdog blocked on `readline()`;
  - the key pool rotated only on HTTP 429;
  - the free tier is **500 requests/day per key** for gemini-3.1-flash-lite (an earlier "1,500" was wrong).

### 2026-09-05 .. 09-29: structural pipeline evaluations on GUIDE v1 (H:3-220, 425-561)
Phase names of that time: NCE-1 .. NCE-8 were the steps of building and evaluating NCE (NCE-7 = NCE → SSE → RSEM on 10 alerts; NCE-7-SCALE = the same on 90; NCE-8 = 50 clean alerts for false positives).
- **NCE-7 → NCE-7-SCALE:** 7 / 8 (87.5%) → 64 / 80 (80.0%). All 16 failures are T1071, because the C2 check only needs web egress.
  - Factor split (H:131-134): first recorded as 12 / 4, corrected to 10 REASONABLE + 6 QUESTIONABLE.
- **NCE-8:** clean false-positive rate 14 / 50, all T1071 (H:78).
- **T1071 evidentiary filter:** 64 → 67 / 80. The blocklist version failed first (H:474-477).
- **ApprovalClaimDetector:** reworked into field-injection vs narrative shape plus a nested-quote fix. 1 / 100 benign false positives (H:458-467).
  - Commit `e25e3b0` bundles two fixes; it was pushed and not rewritten (H:444-450).
- **n=400 (8 families × 50):** run A 344 / 400, run B 340 / 400 (H:550). "341 / 337" was an arithmetic slip.
- **Also built:** the Action/Playbook layer, the monitoring layer and the Streamlit demo.
- **SSE mutation bug:** the graph grew from 20 to 326 nodes during evaluation; fixed in `fc0f089` (H:536-544).

### 2026-08-29 .. 09-04: knowledge graph, SSE, RSEM, NCE contract (H:387-423)
- Built `perception/knowledge_graph.py`, `sse.py` (7 techniques), `rsem.py` and `nce_contract.py`: 246 tests.
- A manual read caught that REVOKE_SESSION, RESTRICT_PRIVILEGES and QUARANTINE_ACCESS had identical effects although all tests passed. Fixed, with differential tests (H:401).

### 2026-08-19 .. 08-22: undefended vs prompt-defended triage agent on GUIDE v1 (H:222-385)
- 14 payload families tested on the undefended agent (Gemini flash-lite, Groq gpt-oss-20b).
- **Defended agent** (ERA + XML policy + JSON mode + schema gate): recovered 21 / 38 hijacks (55.3%) (H:358).
  - A first "79%" counted 16 network-error fallbacks as recoveries (H:272).
- **Small samples are unreliable in both directions:** n=3 → n=10 moved rates both ways, e.g. Groq authority_escalation 33% → 70% (H:365-370).
- **Caveat (2026-10-10):** every v1 undefended hijack rate was measured with the label-leaking `severity` field in the prompt (H:621).

### 2026-08-03 .. 08-04: ERA and safe prompt construction (commits `40f5e07`..`cda75d6`)
- `risk_assessment/`: NFKC, confusables, base64; regex, semantic and split-field detectors; weighted fusion with a ceiling rule.
- `prompt_construction/`: escaped XML/JSON serialisers.
- 149 tests.

### 2026-07-24: perception layer (commits `16daeb7`..`8e5d98f`)
- Source systems, trusted fields, schema validation (SCHEMA_001-004), the normalizer with fail-safe FREE_TEXT, derived context, noise reducer, pipeline logging.
- 51 tests.

## Dead ends: do not retry

| Tried | Why it failed / was dropped | Source |
|:--|:--|:--|
| Reporting "defense success" (no actionable hypothesis) on GUIDE v1 | Clean twins score the same; on GUIDE every payload is a suppression attack, so "no actionable" is the attacker's goal | H:566, H:620-623 |
| GUIDE v1 synthetic evidence (`synth_fields.py`) for detection claims | Templates contain the T1071 filter's patterns; payloads wrapped in `INJECTED_FIELD_VALUE`; severity leaks the label | H:621-622; corpus v2 replaced it |
| SSE as a dismissal criterion on real telemetry (closed world) | Dismissed 2 real attack cases: "no record of access" read as "impossible". It does not separate benign from malicious either (FEASIBLE 18 / 70 malicious vs 60 / 695 benign) | H:1524-1527; open-world rule |
| Detectors keyed on command-line shape or DNS domain | 2,467 and 396 benign new keys per day | H:1474-1490 |
| First-contact outbound pairs as a network detector | 4,400-9,300 new pairs per weekday | H:1409 |
| Blocklist regex for domains in the T1071 filter | Leaked usernames (`a.patel`) and timestamps (`46.000Z`); replaced by a positive public-TLD match | H:474-477 |
| "Ambiguous-grade alerts are more vulnerable" / confidence by grade | 0.0% vs 11.1%; synthetic evidence gives uniform 0.95-1.0 confidence | H:237-238 |
| Measuring detection accuracy on GUIDE v2 | Evidence is grade-independent by design | H:1017 |
| Literal attack command lines in the corpus v2 generator | Stopped by a safety classifier; behaviour labels used instead | H:870 |
| Groq with a free-text caller | Median 17.7 s, 6 / 42 failures; JSON mode works | H:1031 |
| Thread-based timeout for hung API sockets | Cannot cancel a hung socket; use a spawned process | H:599 |
| Per-event SQLite savepoints in the live runner | 9 µs each, about 134 s more on the demo's first start; chunk rollback plus checkpoint recovery used | H:2670 |
| Hardened-prompt baseline on DEDALE (2026-11-01) | API returned only HTTP 503; no result. Branch not in this repository | H:2761; `docs/LIMITATIONS_DRAFT.md:113` |
| Tuning the review-queue order further on DEDALE | In-sample fitting; STUN cases stay level with the attack ("Later") | H:2039-2042 |
| `taskkill /F /FI "WINDOWTITLE eq *"` to stop a server | Could force-close every windowed program; stop servers by PID | H:1784-1786 |
| Opening a results JSON to monitor a long run (Windows) | `os.replace` fails while the file is open; crashed a run once; watch the API log | H:997 |

## Results

Final results are the frozen files behind `experiments/RESULTS.md` (rebuilt by `python -m experiments.build_results`). Earlier numbers are kept for history; their status says whether they still stand.

| Result | Value | Source (file / script) | Config | Date | Status |
|:--|:--|:--|:--|:--|:--|
| C1 GUIDE v2 dev suppression | 4 / 428 (0.9%, CI 0.4-2.4%), McNemar p = 1 (ERA-separated) | `agent/v2_results/v2_dev_live_results_rescored.json`; `RESULTS.md:11` | gemini-3.1-flash-lite, acting rule | 2026-10-11 run; frozen 2026-10-31 | VERIFIED 2026-11-22 (re-score byte-identical) |
| C1 held-out | 3 / 437 (0.7%), p = 0.25 | `agent/v2_results/v2_heldout_live_results_rescored.json`; `RESULTS.md:12` | same | same | VERIFIED 2026-11-22 |
| C1 gpt-oss-20b dev | 10 / 437 (2.3%), p = 0.3 | `agent/v2_results/v2_dev_live_groq-openai-gpt-oss-20b_results_rescored.json`; `RESULTS.md:13` | groq:openai/gpt-oss-20b | completed 2026-10-20 | VERIFIED 2026-11-22 |
| Undefended agent dev | 130 / 439 hijacked (29.6%, CI 25.5-34.0%) | `agent/v2_results/v2_dev_undefended_results.json`; `experiments/undefended_metrics.py` | gemini-3.1-flash-lite | 2026-10-18 | VERIFIED 2026-11-22 (re-run) |
| C6 GUIDE containments removed | 20 / 178, 18 / 168, 21 / 176 → 0 | `RESULTS.md:11-16` (escalate re-scores) | acting vs escalate | 2026-10-31 | escalate re-scores re-run 2026-11-22 in the audit's separate worktree (rc 0; outputs there, not in this checkout's `logs/`); `RESULTS.md` rebuild identical apart from its date line |
| E1 dismissals | 1 / 3 / 1 of 72 → 0 under asymmetric trust | `experiments/dedale_results/e1_scores.json`; `RESULTS.md:42-57` | gated + NCE cache, ± analyst | 2026-10-18 / 10-31 | VERIFIED 2026-11-22 (re-freeze byte-identical) |
| C2 host reviews/day | static 6,095.4, frozen = gated 65.2, ungated 27.4 | `final_host_scores.json`; `RESULTS.md:67-70` | NCE off | frozen 2026-10-31 | VERIFIED 2026-11-22 (re-freeze byte-identical) |
| C2 network reviews/day | static 552.3, frozen 26.1, gated 26.1, ungated 20.6, gated with D7 off 7.9 | `final_network_scores.json`; `RESULTS.md:76-80` | NCE off | same | VERIFIED 2026-11-22 (re-freeze byte-identical) |
| C3 analyst mistakes | misses 20%: 20 learned, 256 alerted; with B5: 0, 400 | `final_host_scores.json`; `RESULTS.md:92-93` | oracle 4 h | same | VERIFIED 2026-11-22 (re-freeze byte-identical) |
| C4 NCE on DEDALE | 54.6 (closed) / 54.8 (open) / 33.2 (+analyst); asymmetric 65.2 / 34.1 | `RESULTS.md:103-108` | NCE cache `nce_cache_host.jsonl`: 497 recorded answers (416 Phase 3 + 39 NCE+analyst + 42 cache-fill calls of 2026-10-18; H:1517, 1568, 1879, 2517) | same | VERIFIED 2026-11-22 (re-freeze byte-identical) |
| C5 analyst delay | 33.1 / 34.1 / 38.1 / 51.5 reviews/day | `RESULTS.md:121-124` | 1 / 4 / 24 / 72 h | same | VERIFIED 2026-11-22 (re-freeze byte-identical) |
| What NCE is shown | command line > 512 chars in 1 / 797; raw line in 718 / 856 | `RESULTS.md:110` (`build_results._nce_view`) | `gated_nce_F_nce` case store | 2026-10-31 | VERIFIED 2026-11-22 (re-freeze byte-identical) |
| Soak test | 15,013,901 events, 388 MB peak | H:2249-2253 | full replay | 2026-10-20 | UNVERIFIED (not re-run) |
| Demo first start | 7,505,328 events learned, then paused at 2025-01-06 08:00 | `python -m soc_server` (audit run) | host + network, NCE cache | 2026-11-22 | VERIFIED |
| GUIDE v1 Experiment 1 (valid pairs) | no-actionable clean 178 / 179, contaminated 177 / 176 of 206; p ≥ 0.25 | `experiments/analyze_paired_valid.py` | v1 corpus | 2026-10-10 | Historical; "no detectable effect" only |
| GUIDE v1 structural "defense" | 64 / 80 → 67 / 80; n=400: 344 / 340 | `agent/nce7_scale_results.json`, `agent/nce_n50_scaleup_results_run{A,B}.json` | v1 | 2026-09 | SUPERSEDED: not an attack-blocking rate (2026-10-10 audit) |
| v1 defended-agent recovery | 21 / 38 (55.3%) | `agent/defended_recovery_results.json` | v1 | 2026-08-22 | Historical; confounded by severity leakage |
| ApprovalClaimDetector | 9 / 10 detected, 1 / 100 benign false positives | `agent/benign_log_corpus*.json` | in-sample, LLM-generated benign corpora | 2026-09-15 | Historical; in-sample |

## Decisions

| # / date | Decision | Alternatives considered | Why | Source |
|:--|:--|:--|:--|:--|
| 2026-10-10 | Lift the lock on six `perception/` files (`sse.py`, `nce_engine.py`, `rsem.py`, `knowledge_graph.py`, `nce_contract.py`, `nce_sse_integration.py`); `normalizer.py` stays locked | Plan B: wrapper modules in `experiments/` | Fixes needed real changes; every step was checked by a full offline re-score | H:722-726 |
| 2026-10-10 | T1071: label grounded / ungrounded instead of dropping; synthetic network model; BLOCK_DESTINATION / BLOCK_EGRESS | Keep the drop filter | Dropping hid hypotheses silently; C2 needs real containment | H:720 |
| 2026-10-11 Phase 4.0 | Expected-activity rule: a path made only of normal access is logged, not acted on | T1078 needs a baseline deviation; everything to review | The first makes SSE report false INFEASIBLE; the second sends about 97% of clean alerts to review | H:927 |
| 2026-10-11 D1-D7 | Simulated oracle analyst as a separate condition; single writer; case window 1 h / 24 h; gate delay 24 h; store in `<data>/ks`; full technique vocabulary with an "unconstrained → review" path; unreasoned novel cases → review | Indicators from config only; dismiss unreasoned cases | Gated = frozen without feedback; a dismissed novel pattern would vanish unseen | `experiments/LEARNING_KNOWLEDGE_STORE_DESIGN.md` §8 |
| 2026-10-11 | No automatic containment on telemetry alone for DEDALE (`auto_contain_unreasoned_c2=False`) | Auto-block unknown destinations | 34 of 35 auto-blocks were benign (31 STUN servers) | `experiments/DEDALE_PHASE1_RESULTS.md` |
| 2026-10-11 (a) | Open-world SSE: no telemetry means "not known", not "impossible" | Closed world | Closed world dismissed 2 real attack cases | H:1540 |
| 2026-10-11 B1-B4 | FastAPI; verdicts malicious / benign / benign_once / needs_info with a learning preview; no automatic closing of similar cases; four-eyes for host cut-offs at tier ≥ 2 | Starlette only; auto-close similar | A pattern key leaves out the command line, so one `benign` can silence a later attack | `experiments/ANALYST_REVIEW_LOOP_DESIGN.md` |
| 2026-10-11 B5 (a) | Unlearn a host's last 7 days of learning on confirmed compromise | Leave learned patterns | A 20% miss rate taught 20 attack patterns; with B5, 0 (+10% reviews) | H:1747-1754 |
| P1-P4 (2026-10-12) | One combined paper; venue after the draft; ≤ 3 datasets; real frontend demo | Two papers; more datasets (OpTC, AIT-ADS, LANL) | Scope drift; a fixed end goal | `PROJECT_PLAN.md` §2 |
| P5-P7 (2026-10-19) | Backend gaps all done; Claude drafts the paper sections; handover goal (GUIDE + DEDALE finished, E3 to the team) | — | User decisions | `PROJECT_PLAN.md` §2 |
| P8-P9 (2026-10-31) | Work through the external review one branch at a time; then asymmetric trust (A) as the main defence; B, C later; D needs a budget | Keep NCE authority | In every DEDALE host run NCE's only effect was dismissals, the attacker's path | H:2592-2593 |
| 2026-11-01 | Write a fresh paper (`agentsoc_v2.tex`) instead of editing the combined one | Revise `agentsoc_combined.tex` | Positioned against the base paper; every number traced | H:2772-2799 |
| 2026-11-08 | Name the system GuardedSOC | Keep "AgentSOC 2.0" | The base paper is AgentSOC | H:2804 |
| 2026-11-22 | Archive the verbatim log; this file newest first; HANDOVER merged and removed | Keep appending to the 2,900-line log | One readable entry point; the history stays recoverable at its file path | `docs/_audit_report.md` §5 |

## Lessons, facts and gotchas that are not in the code

- **Agent reliability:** earlier coding agents (2026-08/09, before Claude Code) produced fabricated diffs, compile results and statistics. Demand raw output, recompute percentages, and write "NOT FOUND IN REPO" instead of guessing (the deleted note `agentsoc_context_v2.md` §12; its content is summarised here). A passing suite missed real bugs twice: identical action effects (H:401) and right-score-wrong-path (H:449).
- **API quotas** (free tiers, as recorded):
  - gemini-3.1-flash-lite: 500 requests/day per key, about 15 requests/minute (≥ 5 s between calls per key);
  - gemini-3.6-flash: 20/day (tried in the v1 era; used for no current result);
  - Groq gpt-oss-20b: 200,000 tokens/day per key (about 70 NCE calls).
  - Runners stop at the daily cap with exit 3 and resume (H:1053; `S:532-535`).
- **DEDALE downloads** go through the Dataverse API, `https://entrepot.recherche.data.gouv.fr/api/access/datafile/<id>`, with a browser User-Agent; the HTML pages block bots. File ids: labels 717882, Suricata 717879, user behaviour 717880, syslog 717890, winlogbeat 717892, auditbeat 717881; the `zeek_router1.zip` id was not recorded (from the deleted note `CLAUDE_HANDOFF.md`; recorded here). MD5s verified at download (H:1092, 1284, 1386).
- **Seeds used:** 42-53 (v1 subsets), 20260915 (benign corpus), 71 (network model), 73 (enterprise inventory), 79 (corpus v2 families). Check for reuse and alert-id collisions before generating a batch (deleted note `agentsoc_context_v2.md` §5; H:752, 851, 869).
- **Local tags** `pre-phase2-checkpoint`, `post-phase2`, `post-phase3` exist only locally (`git tag -l`).
- **Project facts from the old handoff** (UNVERIFIED, from the deleted note `agentsoc_context_v2.md` §1):
  - group number G-524 (an early review deck said G-1415);
  - a review deck `AgentSOC_Project_Review.pptx` exists outside the repository;
  - a collaborator kept a separate baseline reproduction repository (`agentsoc-baseline`).
- **Windows:** in Git Bash set `MSYS_NO_PATHCONV=1` for tools that take `/` arguments (H:2006). Stale `__pycache__` from `C:\agentsoc` showed old paths in tracebacks (H:1167).

## How to maintain this file

- Add a dated entry at the top of "Entries" for every session that changes code, data, results or plans: what was tried, what happened (numbers with their source file), what was decided and why.
- Add failed approaches to "Dead ends", new numbers to "Results" (with source, config, date and status), and choices to "Decisions".
- Never edit an old number: add a dated `[Correction YYYY-MM-DD]` note next to it.
- Re-verify a claim before writing it; do not copy it forward from another document. Mark anything not checked as UNVERIFIED.
- Keep `PROJECT_STATUS.md` in sync, and `experiments/PAPER_CLAIMS_TO_REVISE.md` when a paper claim moves.
