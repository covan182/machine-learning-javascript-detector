"""Approach B analysis: reads the CodeBERT result JSONs saved by final_run() in Colab
(results/codebert/{setting}_seed{seed}.json) and prints/saves:
  1. test PR-AUC per seed, mean +- std, and a bootstrap 95% CI on the seed-averaged scores
  2. paired setting: pair-level accuracy (is the vulnerable version scored above its own fix?)
  3. realistic: windows vs truncation, bootstrap CI of the difference
  4. probes: pairwise accuracy per category
No training happens here; it only reads saved scores.
Run from the project root:  python src/analyse_codebert.py
"""
import glob, json, os
from collections import defaultdict
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

RES_DIR = "results/codebert"
N_BOOT, SEED = 1000, 42
# Reference numbers from earlier stages (DEVELOPMENT_LOG.md); test split.
REFERENCE = {"paired": {"random": 0.5, "tfidf": 0.657},
             "realistic": {"length_only": 0.366, "tfidf": 0.376}}


def load_runs():
    runs = defaultdict(dict)                       # runs[setting][seed] = json
    for path in sorted(glob.glob(f"{RES_DIR}/*_seed*.json")):
        r = json.load(open(path))
        runs[r["setting"]][r["seed"]] = r
    return runs


def seed_average(runs_for_setting, part):
    """Average each function's score over seeds (ids are aligned by name, not position)."""
    per_id = defaultdict(list)
    labels = {}
    for r in runs_for_setting.values():
        p = r[part]
        for i, s in zip(p["ids"], p["score"]):
            per_id[i].append(s)
        if "y" in p:
            labels.update(zip(p["ids"], p["y"]))
    ids = sorted(per_id)
    return ids, np.array([np.mean(per_id[i]) for i in ids]), np.array([labels.get(i, -1) for i in ids])


def bootstrap(stat, groups, n=N_BOOT, seed=SEED):
    """Resample groups (functions, or pairs) with replacement; return the 2.5/97.5 percentiles."""
    rng = np.random.default_rng(seed)
    vals = []
    for _ in range(n):
        v = stat(rng.integers(0, len(groups), len(groups)))
        if v is not None:
            vals.append(v)
    return [round(float(x), 3) for x in np.percentile(vals, [2.5, 97.5])]


def ap_or_none(y, s):
    return average_precision_score(y, s) if 0 < y.sum() < len(y) else None


def test_summary(runs_for_setting):
    per_seed = {seed: round(r["test"]["pr_auc"], 3) for seed, r in sorted(runs_for_setting.items())}
    ids, s, y = seed_average(runs_for_setting, "test")
    out = {"per_seed": per_seed,
           "mean": round(float(np.mean(list(per_seed.values()))), 3),
           "std": round(float(np.std(list(per_seed.values()), ddof=1)), 3) if len(per_seed) > 1 else None,
           "seed_avg_pr_auc": round(float(average_precision_score(y, s)), 3),
           "seed_avg_ci": bootstrap(lambda idx: ap_or_none(y[idx], s[idx]), ids),
           "random_baseline": round(float(y.mean()), 3), "n": len(y), "n_vuln": int(y.sum())}
    return out, dict(zip(ids, s)), dict(zip(ids, y))


def paired_pairs(score):
    """Pairs (vulnerable id, fixed id) from the processed paired test file."""
    df = pd.read_json("data/processed/xss_paired_test.jsonl", lines=True)
    vuln = df[df["label"] == 1]
    pairs = [(v, f) for v, f in zip(vuln["id"], vuln["paired_id"]) if v in score and f in score]
    return pairs


def pair_accuracy(pairs, score):
    wins = np.array([1.0 if score[v] > score[f] else 0.5 if score[v] == score[f] else 0.0 for v, f in pairs])
    ci = bootstrap(lambda idx: wins[idx].mean(), pairs)
    return {"accuracy": round(float(wins.mean()), 3), "ci": ci, "n_pairs": len(pairs), "chance": 0.5}


def pair_level_pr_auc_ci(pairs, score, label):
    """PR-AUC CI resampling whole pairs, because a function and its fix are not independent."""
    def stat(idx):
        ids = [x for k in idx for x in pairs[k]]
        y = np.array([label[i] for i in ids]); s = np.array([score[i] for i in ids])
        return ap_or_none(y, s)
    return bootstrap(stat, pairs)


def diff_ci(score_a, score_b, label):
    """Bootstrap CI of PR-AUC(a) - PR-AUC(b) on the same resampled functions."""
    ids = sorted(set(score_a) & set(score_b))
    y = np.array([label[i] for i in ids])
    a = np.array([score_a[i] for i in ids]); b = np.array([score_b[i] for i in ids])
    def stat(idx):
        if not 0 < y[idx].sum() < len(idx):
            return None
        return average_precision_score(y[idx], a[idx]) - average_precision_score(y[idx], b[idx])
    point = average_precision_score(y, a) - average_precision_score(y, b)
    return {"diff": round(float(point), 3), "ci": bootstrap(stat, ids)}


def probe_summary(runs_for_setting):
    cats = {}
    for line in open("data/probes/probes.jsonl"):
        r = json.loads(line)
        cats[r["pair_id"]] = r["category"]
    per_seed = {}
    for seed, r in sorted(runs_for_setting.items()):
        sc = dict(zip(r["probes"]["ids"], r["probes"]["score"]))
        acc = defaultdict(list)
        for pid, cat in cats.items():
            v, f = sc[f"{pid}|1"], sc[f"{pid}|0"]
            acc[cat].append(1.0 if v > f else 0.5 if v == f else 0.0)
        per_seed[seed] = {c: float(np.mean(a)) for c, a in acc.items()}
    out = {}
    for c in sorted(set(cats.values())):
        vals = [per_seed[s][c] for s in per_seed]
        out[c] = {"per_seed": [round(v, 2) for v in vals], "mean": round(float(np.mean(vals)), 2)}
    return out


def main():
    runs = load_runs()
    if not runs:
        raise SystemExit(f"No result files in {RES_DIR}/")
    summary, scores, labels = {}, {}, {}
    for setting, rs in runs.items():
        summary[setting], scores[setting], labels[setting] = test_summary(rs)
        summary[setting]["seeds"] = sorted(rs)
        summary[setting]["probes"] = probe_summary(rs)

    if "paired" in scores:
        pairs = paired_pairs(scores["paired"])
        summary["paired"]["pair_accuracy"] = pair_accuracy(pairs, scores["paired"])
        summary["paired"]["seed_avg_ci_pairlevel"] = pair_level_pr_auc_ci(pairs, scores["paired"], labels["paired"])
    if "realistic" in scores and "trunc_realistic" in scores:
        summary["windows_minus_trunc"] = diff_ci(scores["realistic"], scores["trunc_realistic"], labels["realistic"])

    summary["reference_test"] = REFERENCE
    os.makedirs("results", exist_ok=True)
    with open("results/codebert_summary.json", "w") as f:
        json.dump(summary, f, indent=2)

    # Readable printout
    for setting in runs:
        t = summary[setting]
        print(f"\n=== {setting} (seeds {t['seeds']}) test, n={t['n']}, vulnerable={t['n_vuln']}, random={t['random_baseline']}")
        print(f"  PR-AUC per seed {t['per_seed']}  mean {t['mean']} +- {t['std']}")
        print(f"  seed-averaged PR-AUC {t['seed_avg_pr_auc']}  95% CI {t['seed_avg_ci']}")
        if setting == "paired":
            pa = t["pair_accuracy"]
            print(f"  pair-level CI {t['seed_avg_ci_pairlevel']}; vuln scored above its fix: "
                  f"{pa['accuracy']} CI {pa['ci']} over {pa['n_pairs']} pairs (chance 0.5)")
        print("  probes (pairwise accuracy, chance 0.5; with 20 pairs 0.30-0.70 is chance):")
        for c, v in t["probes"].items():
            print(f"    {c:<22} mean {v['mean']:.2f}  per seed {v['per_seed']}")
    if "windows_minus_trunc" in summary:
        d = summary["windows_minus_trunc"]
        print(f"\nRealistic test, windows minus truncation PR-AUC: {d['diff']}  95% CI {d['ci']}")
    print(f"\nReference (test): {REFERENCE}")
    print("Saved results/codebert_summary.json")


if __name__ == "__main__":
    main()
