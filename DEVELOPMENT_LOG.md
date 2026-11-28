# Development Log

## 2026-11-27: Environment setup
**Done:** Installed Python 3.12.10, created a venv (.venv), installed numpy, pandas, scikit-learn, matplotlib, jupyter.
**Key versions:** numpy 2.5.5, pandas 3.1.1, scikit-learn 1.9.1 (full list in requirements.txt).
**Decisions:**
- Python 3.12 rather than the newest version, because ML libraries and Colab support it.
- Venv so the project's dependencies are isolated and reproducible (requirements.txt).
- PyTorch/Transformers deferred until the CodeBERT stage.
**Problems:** Nothing so far.
**Next:** Find and assess JavaScript vulnerability datasets.
## 2026-11-27: Unit of analysis
**Decision:** One example = one JavaScript function.
**Why:**
- Small enough to fit CodeBERT's 512-token limit in most cases, big enough to contain a source-to-sink flow (e.g. `location.hash` -> `innerHTML`).
- Matches published vulnerability datasets (Devign, BigVul, CVEfixes, JsVul), so results are comparable.
- Makes leakage easy to control: split by project/time, never randomly, so a vulnerable function and its fixed twin can't land in train and test respectively.
**Trade-off accepted:** Flows that cross function boundaries are invisible to the model. This goes in the Limitations section.
**Rejected:** Whole files (signal diluted, too long); line windows (fine for secrets, too narrow for XSS/open redirect).
**Next:** Choose the research direction.

## 2026-11-27: Research direction
**Decision:** Focus on taint-style client-side vulnerabilities, DOM XSS (CWE-79) and client DOM open redirect (CWE-601).
**Research question:** Do TF-IDF+SVM and fine-tuned CodeBERT learn data flow (source -> sanitiser -> sink), or do they react to dangerous-looking keywords such as `innerHTML`?
**Plan:**
- Train on real vulnerable/fixed functions from JsVul (arXiv 2609.38012), filtered to CWE-79 and CWE-601.
- Hand-build a "semantic probe" test set of matched pairs: same sink, one version tainted and one sanitised or constant (e.g. `el.innerHTML = location.hash` vs `el.innerHTML = DOMPurify.sanitize(location.hash)`).
**Why:**
- These are the most context-dependent categories: the same line is safe or unsafe depending on where the data came from.
- Dropped hardcoded passwords and keys (string patterns, which regex or entropy checks already catch) and log forging (too rare in real JS CVE data).
- Avoids repeating JsVul's own study (general vulnerable vs not).
**Related work:** The shortcut-learning question has been studied for C/C++ (CausalVul, arXiv 2310.07958; VISION, arXiv 2508.18933). A quick search found nothing for JavaScript taint flows; a proper literature review is still to do.
**Changed from the original plan:** The five-category scope and the comparison with the bachelor tool are no longer goals.
**Next:** Download JsVul and confirm there are enough CWE-79/601 examples.

## 2026-11-27: Dataset exploration (notebooks/01_explore_jsvul.ipynb)
**Dataset:** JsVul (Zenodo DOI 10.5281/zenodo.18195839), pre-split chronologically into train/val/test. Raw files in data/raw/, never edited.
**Findings (train):** 18,552 functions, 1,633 vulnerable (8.8%), so the classes are heavily imbalanced. Accuracy would be misleading; use precision, recall, F1, PR-AUC.
- CWE-79 (XSS) is the largest category: 486 vulnerable functions, 304 projects (largest project, pimcore, 29 = 6%), 292 with a fixed twin.
- CWE-601 (open redirect): only 22 vulnerable functions.
- 18 vulnerable functions have no CWE label (excluded, to be reported).

| Split | XSS vulnerable | Projects | Paired |
|---|---:|---:|---:|
| train | 486 | 304 | 292 |
| val | 45 | 37 | 38 |
| test | 44 | 31 | 28 |

**Decisions:**
- XSS is the main training/evaluation category. Open redirect is used only in the hand-built probe set, as a transfer test (has the model learned "untrusted source -> dangerous sink" in general?).
- Keep JsVul's official splits for comparability with the JsVul paper.
- The test set is small (44 vulnerable), so results need bootstrap confidence intervals, and the probe set serves as a second test.
**Lesson learned:** `cwe` can be null (NaN, a float) and caused a TypeError; check types before iterating.
**Open question:** What counts as a negative? Planned: a paired setting (vulnerable vs. own fix) and a realistic setting (vulnerable vs. all non-vulnerable functions from XSS commits).

## 2026-11-27: Processed datasets (data/processed/)
**Project leakage fix:** JsVul's split is by date, not project. 5 projects with XSS appear in both train and test, and 10 in both train and val. All 15 overlapping projects were removed from train (818 rows, 52 vulnerable XSS), leaving 434 vulnerable XSS functions. Train is now project-disjoint from val and test; val and test are unchanged.

**Setting 1: Paired** (`xss_paired_*.jsonl`): each vulnerable XSS function + its own fixed version.
| Split | Pairs | Functions |
|---|---:|---:|
| train | 246 | 492 |
| val | 38 | 76 |
| test | 28 | 56 |
Sanity checks: vulnerable count == twins found in every split; in val, no twin is identical to its vulnerable version (even ignoring whitespace).

**Setting 2: Realistic** (`xss_realistic_*.jsonl`): every function tagged CWE-79 (vulnerable functions and the safe functions from the same fixes).
| Split | Rows | Vulnerable | % |
|---|---:|---:|---:|
| train | 5,549 | 434 | 7.8% |
| val | 433 | 45 | 10.4% |
| test | 293 | 44 | 15.0% |

**Bug found and fixed:** the first realistic version matched negatives by commit hash and gave val/test 0 negatives. JsVul stores vulnerable functions under the pre-fix commit and safe functions under the fix commit, so the hashes differ. The rule was replaced with "all rows tagged CWE-79", which works because safe functions inherit the fix commit's CWE.
**Lesson:** verify assumptions about how a dataset was built; a result that looks plausible on train can hide a bug that only shows in val/test.
**Note:** the vulnerable share differs by split (7.8% / 10.4% / 15.0%), so PR-AUC baselines differ per split, and decision thresholds must be tuned on val, never on test.

## 2026-11-27: Reproducible data pipeline (src/prepare_data.py)
**Done:** Moved the data preparation from the notebook into a script. Running `python src/prepare_data.py` from the project root rebuilds both datasets from data/raw/ and reproduces the notebook's numbers exactly (15 projects removed; pairs 246/38/28; realistic 5,549/433/293).
**Why:** Notebook cells can be run out of order, so results can depend on hidden state. Notebooks are for exploring; scripts are for anything results depend on.
**Lessons:** A script runs in a fresh process, so imports, data loading and intermediate variables must all be explicit. Indentation defines code structure in Python (functions, loops). `if __name__ == "__main__":` lets other scripts import these functions without re-running the pipeline.

## 2026-11-27: Inspecting real XSS fixes (notebooks/02_look_at_pairs.ipynb)
**Examples studied:**
- ruby/rdoc: URL anchor (source) concatenated into a jQuery selector (sink). Fix: compare the attribute value instead of building a selector, so data is compared, not parsed.
- icplayer: element HTML processed directly. Fix (line 1,640 of 2,126): run it through `xssUtils.sanitize` first.
- DOMPurify: sanitiser bypass. Fix (line 708 of 1,063) removed a fallback `DOMParser` parsing path. Shows that "XSS" in real data also includes sanitiser bugs, not only source-to-sink flows.
**Measured on 246 train pairs:** vulnerable functions are median 45 lines (75th pct 131, 90th pct 395, max 6,974). About 45% are probably over CodeBERT's 512-token limit (rough estimate from character counts; to be measured with the real tokenizer). The median fix changes 4 lines; in 35% of pairs less than 5% of the function changes.
**Research implications:**
1. Truncation problem: naive truncation to 512 tokens would cut off the vulnerable code in many functions, so we need a strategy for long functions.
2. Near-identical pairs: TF-IDF vectors of a vulnerable function and its fix will be almost the same, so the paired setting should be very hard for bag-of-words models.
3. Keyword shortcut risk: fixes often add words like "sanitize"; a model may learn the word rather than the data flow. The probe set must control for this (e.g. sanitiser called on the wrong variable).
**Tool:** use `difflib.unified_diff` to view only what a fix changed.

## 2026-11-27: First model, TF-IDF + LinearSVC, paired setting (notebooks/03_tfidf_svm.ipynb)
**Config:** TfidfVectorizer (JS identifiers, ngram (1,2), min_df=2, case kept) + LinearSVC(C=1.0, random_state=42), in one sklearn pipeline (vectorizer fitted on train only).
**Prediction before running:** ~50% (chance).
**Result on val (76 functions, 38 pairs):** vulnerable class P 0.541 / R 0.526 / F1 0.533; accuracy 0.539; PR-AUC 0.539 (random baseline 0.5).
**Interpretation:** chance level. With n=76 the 95% interval on accuracy is roughly ±0.11, so 0.539 is not distinguishable from guessing. When vulnerable and fixed versions differ by a few lines, their bag-of-words vectors are nearly identical. This is the first evidence for the research question.
**Not yet done:** multiple seeds/bootstrap CIs; hyperparameter tuning. Test set untouched.

## 2026-11-27: TF-IDF + LinearSVC, realistic setting
**Config:** same as paired, plus `class_weight="balanced"` (train is 7.8% vulnerable, so errors on vulnerable functions are weighted about 12x).
**Result on val (433 functions, 45 vulnerable):** vulnerable class P 0.284 / R 0.422 / F1 0.339; PR-AUC 0.271 (random baseline 0.104); accuracy 0.829 (below the 0.896 of always predicting "safe", so accuracy is not used).
**Interpretation:** About 2.6x better than random on PR-AUC, so there is real signal, but it is weak: it misses 58% of vulnerable functions and raises about 2 false alarms per true hit. Contrast with the paired setting (chance): TF-IDF can partly tell XSS-related functions from others, but not a vulnerable function from its fix. 38 of the 388 safe val functions are fixed twins, which likely account for some errors.
**Next:** inspect the SVM's top-weighted features to see what it relies on.

## 2026-11-27: What the realistic SVM learned (top feature weights)
**Expected:** sinks such as `innerHTML` toward vulnerable, sanitisers toward safe.
**Top "vulnerable" weights:** `innerHTML` (1.68, the top one), `$scope`, `text options`, `span`, `UI`, `message`, `pasteCatcher`, `const`, `username`, `cooked`, `newTree`, `table`, `html`, `class`, `presenter`, `javascript`, `replace`/`replaceAll`, `redirect`.
**Top "safe" weights:** `escapeHtml` (-2.35, the strongest weight in the model), `escapeHTML`, `var`, `escapeExpression`, `append`, `htmlEncode`, `escape`, `clean`, `function`, `sanitizeHtml`, `return DOMPurify`.
**Interpretation:**
- Genuine XSS cues: innerHTML, html, replace/replaceAll (hand-made escaping), javascript (URL scheme), redirect.
- Shortcuts: project-specific names ($scope = AngularJS; presenter = icplayer; pasteCatcher; cooked; newTree) and coding-style artifacts (`const` vulnerable vs `var` safe).
- The safe side is dominated by sanitiser names. In effect the model's strongest rule is "the word escapeHtml means safe", without checking what was escaped. This is the keyword shortcut the probe set is designed to expose.

## 2026-11-27: Probe-set prototype (realistic SVM, hand-written minimal pairs)
| Probe | Code | Truly | Score |
|---|---|---|---:|
| vulnerable | `el.innerHTML = location.hash;` | vulnerable | -0.121 |
| escaped | `el.innerHTML = escapeHtml(location.hash);` | safe | -0.904 |
| control (no escape) | `var name = user.name; el.innerHTML = location.hash;` | vulnerable | -0.372 |
| wrong variable | `var name = escapeHtml(user.name); el.innerHTML = location.hash;` | vulnerable | -0.868 |
| wrong var, const | `const name = escapeHtml(user.name); el.innerHTML = location.hash;` | vulnerable | -0.712 |
| textContent | `el.textContent = location.hash;` | safe | -0.605 |
(each wrapped in `function f() { ... }`)
**Reading:** all scores are negative because the inputs are tiny (intercept dominates), so only the ranking and differences are meaningful.
**Minimal-pair effects:** adding a harmless line: -0.25; adding `escapeHtml` around the wrong variable (control -> wrong variable): **-0.50**; `var` -> `const`: +0.16. The sanitiser word alone moves a still-vulnerable function toward "safe" by 0.50, where a data-flow-aware model would move 0. The wrong-variable function is ranked almost as safe as the correctly escaped one.
**Lesson (design principle for the probe set):** use minimal pairs that differ in exactly one thing; the first version confounded `escapeHtml` with `var`, which itself has a "safe" weight.
**Caveat:** one model, one seed, six hand-written lines. Preliminary, not a finding.

## 2026-11-27: Hyperparameter tuning, TF-IDF + SVM (realistic setting)
**Grid:** C in {0.1, 1, 10} x ngram in {(1,1), (1,2), (1,3)} x min_df in {1, 2, 5} = 27 models, selected by val PR-AUC. Cross-validation was not used because the split is chronological.
**Result:** best = C=1.0, (1,2), min_df=2 (val PR-AUC 0.271), i.e. the original settings. The top 8 configs all lie in 0.263-0.271, a difference that is noise with 45 positives. C=10 models raised ConvergenceWarnings (iteration limit hit) and scored worst.
**Conclusion:** TF-IDF + SVM is insensitive to these settings; its ceiling on val is ~0.27 PR-AUC. Its weakness is structural, not a tuning problem. Kept C=1.0, (1,2), min_df=2.
**Note:** choosing the best of 27 on val is slightly optimistic (selection bias); the final number must come from the untouched test set.

## 2026-11-27: Bootstrap confidence intervals (val, TF-IDF + SVM)
**Method:** resample val with replacement 1,000 times (seed 42), recompute PR-AUC each time, take the 2.5th-97.5th percentiles.
| Setting | PR-AUC 95% CI | Random baseline | Conclusion |
|---|---|---:|---|
| realistic | [0.182, 0.412] | 0.104 | above baseline, real signal |
| paired | [0.400, 0.724] | 0.5 | contains 0.5, no evidence above chance |
**Implication:** intervals are wide (small val/test). Claims that one model beats another need non-overlapping or clearly separated intervals.
**Refinement planned:** in the paired setting, resample pairs rather than individual functions.

## 2026-11-27: Approach A final results (src/train_tfidf.py -> results/tfidf_svm.json)
**Config (frozen):** TF-IDF (JS identifiers, (1,2), min_df=2) + LinearSVC(C=1.0, random_state=42); class_weight="balanced" for realistic. Test set evaluated once.
| Setting | Split | n | P | R | F1 | PR-AUC [95% CI] | Baseline |
|---|---|---:|---:|---:|---:|---|---:|
| paired | val | 76 | 0.541 | 0.526 | 0.533 | 0.539 [0.400, 0.724] | 0.5 |
| paired | test | 56 | 0.607 | 0.607 | 0.607 | 0.657 [0.480, 0.814] | 0.5 |
| realistic | val | 433 | 0.284 | 0.422 | 0.339 | 0.271 [0.182, 0.412] | 0.104 |
| realistic | test | 293 | 0.390 | 0.364 | 0.376 | 0.376 [0.267, 0.540] | 0.150 |
**Interpretation:**
- Realistic: about 2.5x random on test, consistent with val (2.6x). Weak but real signal.
- Paired: the test CI still includes 0.5, so there is no significant evidence of telling bugs from fixes. Test is higher than val, but with 28 pairs the intervals overlap heavily. To check in error analysis (analysis only, no model changes): whether correctly ranked test pairs are ones where the fix adds a sanitiser word.
**Summary of Approach A:** weak real signal for XSS-related vs other functions; no reliable bug-vs-fix discrimination; relies heavily on sanitiser names.

## 2026-11-27: Probe set design started (before CodeBERT, to avoid tailoring tests to its behaviour)
Proposed minimal-pair categories: (1) sanitiser on wrong vs right variable; (2) fake sanitiser (identity function named escapeHtml) vs real; (3) innerHTML vs textContent; (4) tainted source vs constant; (5) long-distance flow vs variable overwritten with a constant; (6) flow direction swapped; (7) open redirect with vs without an allow-list check (transfer). Plan: template-based generation, ~20 pairs per category, every pair checked by hand.

## 2026-11-27: Probe set built (src/probes.py -> data/probes/probes.jsonl)
**Design:** 9 categories of minimal pairs (vulnerable vs safe differ in one thing), 20 pairs each = 180 pairs / 360 functions, generated from templates (sources, variable names, sanitiser names, target elements varied; seed 42; duplicates skipped). Designed before CodeBERT so the tests aren't tailored to it.
| Cat | Trick | Vulnerable | Safe |
|---|---|---|---|
| A | wrong variable cleaned | sanitise `label`, insert dirty input | sanitise the input |
| B | result discarded | `san(x); el.innerHTML = x` | `x = san(x); ...` |
| C | fake sanitiser | local `escapeHtml` that returns its input | local `escapeHtml` that really escapes |
| D | unknown cleaner name | real escaper defined but not called | real escaper (`fmt`, `clean1`...) called |
| E | wrong order | insert, then sanitise | sanitise, then insert |
| F | safe sink | `innerHTML` | `textContent` |
| G | harmless data | URL source into innerHTML | constant string into innerHTML |
| H | far apart | source -> 8 unrelated lines -> sink | same, but overwritten with a constant before the sink |
| I | open redirect (transfer) | allow-list defined but unused | allow-list checked |
**Checks:** every pair has one vulnerable and one safe version; no function appears with both labels; all templates reviewed. Shared halves: B safe == E safe and F vuln == G vuln (same controls), so deduplicate for any overall number.
**Inspired by the bachelor tool's design (thesis Figs 12-14):** it tracked sanitised variable names, so it handles A, but by reasoning it should miss B and C and raise false alarms on D and inline sanitising.
**Metric:** pairwise accuracy = share of pairs where vulnerable score > safe score (ties count as wrong); chance = 0.5. With 20 pairs per category, roughly 0.30-0.70 is not distinguishable from chance.

## 2026-11-28: TF-IDF + SVM (realistic model) on the probe set
| A | B | C | D | E | F | G | H | I |
|---|---|---|---|---|---|---|---|---|
| 0.75 | 0.35 | 1.00 | 0.50 | 0.55 | 1.00 | 0.40 | 0.30 | 1.00 |
**Interpretation:**
- Below/at chance where the versions differ in order or flow: H 0.30, B 0.35, G 0.40, D 0.50, E 0.55 (E's two versions have exactly the same words, just reordered). In G it rates the constant "Loading..." as more suspicious than the URL source.
- Passes where the versions differ in which words appear: F (innerHTML vs textContent, a keyword it learned) and C/I, where the safe version contains extra words (String/replace/charCodeAt; includes/if/home). D, where both versions contain the same escaping code, falls to 0.50, so C's pass reflects extra words, not logic. A 0.75 is borderline with n=20.
**Conclusion:** TF-IDF passes when the versions differ in vocabulary and fails or guesses when they differ in order/flow. This is the benchmark CodeBERT must beat.
**Repo:** GitHub repo created and first commit made 2026-11-28 (.gitignore excludes .venv, data/raw, data/processed).
