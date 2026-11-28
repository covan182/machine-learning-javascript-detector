import os
import pandas as pd

def xss_projects(df):
    vuln = df[df["label"] == 1]
    xss = vuln[vuln["cwe"].apply(lambda c: isinstance(c, list) and "CWE-79" in c)]
    return set(xss["project"])

def build_paired(df):
    is_xss = df["cwe"].apply(lambda c: isinstance(c, list) and "CWE-79" in c)
    vuln = df[(df["label"] == 1) & is_xss & df["paired_id"].notna()]
    fixed = df[df["id"].isin(vuln["paired_id"])]
    print(f"vulnerable: {len(vuln)}, fixed twins found: {len(fixed)}")
    return pd.concat([vuln, fixed])[["id", "paired_id", "project", "body", "label"]]

def build_realistic(df):
    is_xss = df["cwe"].apply(lambda c: isinstance(c, list) and "CWE-79" in c)
    out = df[is_xss]
    print(f"{len(out)} rows, {out['label'].sum()} vulnerable ({out['label'].mean():.1%})")
    return out[["id", "paired_id", "project", "body", "label"]]

def main():
    # 1. Load the raw splits
    train = pd.read_json("data/raw/train.jsonl", lines=True)
    val = pd.read_json("data/raw/val.jsonl", lines=True)
    test = pd.read_json("data/raw/test.jsonl", lines=True)

    # 2. Remove train projects that also appear in val/test
    train_p, val_p, test_p = xss_projects(train), xss_projects(val), xss_projects(test)
    overlap = (train_p & test_p) | (train_p & val_p)
    train_clean = train[~train["project"].isin(overlap)]
    print(f"removed {len(overlap)} overlapping projects from train")

    # 3. Build and save both settings
    os.makedirs("data/processed", exist_ok=True)
    splits = [(train_clean, "train"), (val, "val"), (test, "test")]

    for df, name in splits:
        build_paired(df).to_json(f"data/processed/xss_paired_{name}.jsonl", orient="records", lines=True)

    for df, name in splits:
        build_realistic(df).to_json(f"data/processed/xss_realistic_{name}.jsonl", orient="records", lines=True)


if __name__ == "__main__":
    main()

if __name__ == "__main__":
    main()