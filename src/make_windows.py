"""Cut functions into 512-token windows for CodeBERT (sliding-window approach).

Training windows (train split):
  - safe functions: every window, label 0
  - vulnerable functions that fit in one window: label 1
  - long vulnerable functions: only windows overlapping the lines changed by the fix
    get label 1; their other windows are left out of training (we don't know if they're safe)
  - long vulnerable functions without a fixed twin: skipped (no way to locate the bug)
Evaluation windows (val/test): every window of every function, with the function's label.
At test time the function score = max over its window scores, so the diff is never used.

Run from the project root:  python src/make_windows.py
"""
import difflib, json, os
import pandas as pd
from transformers import AutoTokenizer

WINDOW = 510   # 512 minus the start and end tokens CodeBERT adds
STRIDE = 256   # windows overlap by half, so code at a border appears whole in some window


def window_starts(n_tokens):
    if n_tokens <= WINDOW:
        return [0]
    starts = list(range(0, n_tokens - WINDOW + 1, STRIDE))
    if starts[-1] + WINDOW < n_tokens:          # make sure the end of the function is covered
        starts.append(n_tokens - WINDOW)
    return starts


def changed_char_spans(vuln_body, fixed_body):
    """Character ranges in the vulnerable function that the fix removed or changed."""
    a = vuln_body.splitlines(keepends=True)
    b = fixed_body.splitlines(keepends=True)
    line_start = [0]
    for line in a:
        line_start.append(line_start[-1] + len(line))
    spans = []
    for tag, i1, i2, _, _ in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag in ("replace", "delete"):
            spans.append((line_start[i1], line_start[i2]))
        elif tag == "insert":                    # fix only added lines: mark the lines around the insertion point
            spans.append((line_start[max(i1 - 1, 0)], line_start[min(i1 + 1, len(a))]))
    return spans


def build(df, tok, training):
    bodies = dict(zip(df["id"], df["body"]))
    rows, stats = [], {"functions": 0, "windows": 0, "positive_windows": 0,
                       "skipped_long_vuln_no_twin": 0, "vuln_without_positive_window": 0}
    for r in df.itertuples():
        enc = tok(r.body, add_special_tokens=False, return_offsets_mapping=True)
        ids, offsets = enc["input_ids"], enc["offset_mapping"]
        starts = window_starts(len(ids))
        stats["functions"] += 1

        spans = None
        if training and r.label == 1 and len(starts) > 1:
            twin = r.paired_id if isinstance(r.paired_id, str) and r.paired_id in bodies else None
            if twin is None:
                stats["skipped_long_vuln_no_twin"] += 1
                continue
            spans = changed_char_spans(r.body, bodies[twin])

        n_pos = 0
        for k, s in enumerate(starts):
            e = min(s + WINDOW, len(ids))
            label = int(r.label)
            if spans is not None:                # long vulnerable function in training: use the diff
                c0, c1 = offsets[s][0], offsets[e - 1][1]
                if not any(lo < c1 and hi > c0 for lo, hi in spans):
                    continue                     # window doesn't touch the bug: leave it out
            rows.append({"func_id": r.id, "window": k, "func_label": int(r.label),
                         "label": label, "input_ids": ids[s:e]})
            n_pos += label
        if r.label == 1 and n_pos == 0:
            stats["vuln_without_positive_window"] += 1
    stats["windows"] = len(rows)
    stats["positive_windows"] = sum(x["label"] for x in rows)
    return rows, stats


def main():
    tok = AutoTokenizer.from_pretrained("microsoft/codebert-base")
    os.makedirs("data/windows", exist_ok=True)
    for setting in ["paired", "realistic"]:
        for split in ["train", "val", "test"]:
            df = pd.read_json(f"data/processed/xss_{setting}_{split}.jsonl", lines=True)
            rows, stats = build(df, tok, training=(split == "train"))
            with open(f"data/windows/{setting}_{split}.jsonl", "w") as f:
                for x in rows:
                    f.write(json.dumps(x) + "\n")
            print(f"{setting:9} {split:5}", stats)


if __name__ == "__main__":
    main()
