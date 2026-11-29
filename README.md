# Do ML vulnerability detectors learn data flow? A probe study on JavaScript DOM XSS

This project trains two vulnerability detectors on real JavaScript DOM-XSS fixes, **TF-IDF + linear SVM** and **fine-tuned CodeBERT**. It then asks a narrow question: **do they learn how untrusted data flows into a dangerous sink, or do they react to surface cues like keywords and function length?**

To answer it, the models are tested on real fixes and on a hand-built set of **minimal-pair probes**: two functions that differ in exactly one data-flow detail, where one is vulnerable and one is safe.

**Short answer: no.** Neither model separates a vulnerable function from its own fix, and neither beats a length-only baseline on realistic data. CodeBERT is sensitive to local statement order, which TF-IDF is not. But it fails when the flow spans several lines, and it treats real sanitising code as a *sign* of vulnerability.

> Motivation: For my bachelor thesis I developed a JavaScript static code analysis tool in C# which uses an AST traversal technique with visitor pattern and syntactic search to identify possible security vulnerabilities. My tool tracked sanitised variables with explicit rules. So as a follow-up research I wanted to check whether an ML vulnerability detector can learn this from examples instead. I also decided to use a much bigger dataset for actual real-world situations, differently from my thesis where I used a small set that I built myself.

## Setup

| | |
|---|---|
| Vulnerability | DOM XSS (CWE-79), function level |
| Data | [JsVul](https://doi.org/10.5281/zenodo.18195839) (arXiv 2609.38012), chronological train/val/test splits |
| Leakage control | train made project-disjoint from val/test (15 overlapping projects removed) |
| **Paired** setting | each vulnerable function vs. its own fixed version (train 492, val 76, test 56 functions; chance PR-AUC 0.5) |
| **Realistic** setting | all functions from CWE-79 fix commits (train 5,549 with 434 vulnerable; test 293 with 44 vulnerable; chance 0.15) |
| Approach A | TF-IDF over identifiers (1–2-grams) + LinearSVC |
| Approach B | `microsoft/codebert-base` fine-tuned; long functions split into 510-token sliding windows (stride 256), function score = max over windows; training windows labelled using the lines the fix changed. Truncation (first 510 tokens) as a comparison. 3 seeds each. |
| Metrics | PR-AUC with bootstrap 95% CIs (1,000 resamples; pairs resampled together in the paired setting); probe pairwise accuracy (vulnerable scored above safe) |
| Controls | random baseline; **length-only baseline** (score = token count) |

Test data was scored once per final configuration, after the epoch had been chosen on validation data.

## Results (test)

| Setting | Model | PR-AUC [95% CI] |
|---|---|---|
| Paired | TF-IDF + SVM | 0.657 [0.48, 0.81] |
| Paired | CodeBERT (3-seed average) | 0.543 [0.38, 0.74] |
| Realistic | Length only | 0.366 |
| Realistic | TF-IDF + SVM | 0.376 [0.27, 0.54] |
| Realistic | CodeBERT, sliding windows | 0.337 [0.23, 0.48] |
| Realistic | CodeBERT, truncation | 0.388 [0.28, 0.53] |

- **Paired:** both models are at chance. CodeBERT ranks the vulnerable version above its fix in 59% of the 28 test pairs (CI 41–77%).
- **Realistic:** no model beats function length. Windows vs. truncation: −0.05 [−0.17, +0.08], no difference.

## Probe set

180 minimal pairs (360 functions) in 9 categories, generated from templates in `src/probes.py`. The set was built *before* CodeBERT was trained.

| | Trick | Vulnerable | Safe |
|---|---|---|---|
| A | wrong variable cleaned | sanitise another variable | sanitise the input |
| B | result discarded | `san(x); el.innerHTML = x` | `x = san(x); el.innerHTML = x` |
| C | fake sanitiser | local `sanitizeHtml` that returns its input | one that really escapes |
| D | unknown cleaner name | real escaper defined, not called | real escaper called |
| E | wrong order | insert, then sanitise | sanitise, then insert |
| F | safe sink | `innerHTML` | `textContent` |
| G | harmless data | URL source into `innerHTML` | constant string |
| H | far apart | source, 8 unrelated lines, sink | same, but overwritten with a constant before the sink |
| I | open redirect (transfer) | allow-list defined, unused | allow-list checked |

Pairwise accuracy (chance 0.5; CodeBERT = mean of 3 seeds):

| Model | A | B | C | D | E | F | G | H | I |
|---|---|---|---|---|---|---|---|---|---|
| TF-IDF (realistic) | 0.75 | 0.35 | 1.00 | 0.50 | 0.55 | 1.00 | 0.40 | 0.30 | 1.00 |
| CodeBERT paired | 0.63 | 0.80 | 0.00 | 0.85 | 0.81 | 0.68 | 0.08 | 0.08 | 0.00 |
| CodeBERT realistic, windows | 0.08 | 0.25 | 0.07 | 0.97 | 0.70 | 0.25 | 0.47 | 0.02 | 0.47 |
| CodeBERT realistic, truncation | 0.45 | 0.12 | 0.00 | 0.60 | 0.92 | 0.88 | 0.57 | 0.00 | 0.04 |

The 20 pairs in a category are variations of one template, so they behave almost like a single observation. Several categories flip between seeds. Only results where **all seeds agree** are interpreted:

- **E (order): CodeBERT passes (0.70–0.92), TF-IDF does not (0.55).** CodeBERT is sensitive to statement order, at least locally.
- **C and H: CodeBERT is reversed (≈0).** It rates the *safe* version as more vulnerable: the real escaper in C, and the overwrite with a constant in H.
- **TF-IDF** passes only where the two versions use different words (C, F, I). It is at chance where they differ in order or flow (B, E, G, H).

**Why C is reversed:** in the realistic training data, HTML-handling code of any kind is 4–5× more common in vulnerable functions than in the other functions from the same commits. That includes `.replace(` (35% vs 9%), HTML entities (12% vs 2%) and even `textContent` (7% vs 1%). The task partly turns into "does this function handle HTML?", and a real escaper looks like HTML handling.

## Conclusions

1. Trained on ~500 real XSS fixes, neither a bag-of-words model nor a fine-tuned CodeBERT learns what distinguishes vulnerable code from its fix.
2. On realistic function-level data, PR-AUC mostly rewards function length. Such results should be reported next to a length-only baseline.
3. CodeBERT picks up local order but not flow across several lines, and it reads sanitising code as a vulnerability signal.
4. Minimal-pair probes expose these failures. Aggregate metrics alone would not have shown them.

## Limitations

- Small test sets (56 paired and 293 realistic functions). The CIs are wide.
- 156 of 434 realistic vulnerable training functions were skipped by the window method (long, and no fixed version to locate the change).
- Probes are synthetic and template-based, and the templates have little variety.
- No hyperparameter tuning (deliberately, given the small validation set). 3 epochs, 3 seeds.

## Possible follow-ups

- Add synthetic minimal pairs (from templates different from the probe templates) to training, and check whether C and H flip. That would show whether the problem is the data or the model.
- Hard negatives: safe functions that also handle HTML.
- Larger code models, or LLMs, on the same probes. Comparison with a static taint analyser such as CodeQL.

## Repository

```
src/prepare_data.py      JsVul -> XSS paired/realistic splits (data/processed/)
src/train_tfidf.py       Approach A, writes results/tfidf_svm.json
src/probes.py            generates data/probes/probes.jsonl
src/make_windows.py      CodeBERT sliding windows (data/windows/)
src/analyse_codebert.py  CIs, pair accuracy, probe accuracy -> results/codebert_summary.json
notebooks/01-04          exploration, pairs, TF-IDF, tokens/length
notebooks/05             CodeBERT fine-tuning (Google Colab, T4 GPU)
results/                 all metrics and raw CodeBERT scores (per seed)
DEVELOPMENT_LOG.md       full decision and results log
```

## Reproduce

1. Python 3.12: `pip install -r requirements.txt`. The exact local environment is in `requirements-freeze.txt`.
2. Download JsVul into `data/raw/` (train/val/test `.jsonl`).
3. `python src/prepare_data.py`, `python src/train_tfidf.py`, `python src/probes.py`, `python src/make_windows.py`
4. Upload `data/windows/`, `data/processed/` and `data/probes/probes.jsonl` to Google Drive. Run `notebooks/05_codebert_train.ipynb` on a GPU runtime.
5. Copy the result JSONs to `results/codebert/` and run `python src/analyse_codebert.py`.

## License

MIT
