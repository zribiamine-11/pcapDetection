"""
Data preparation: CSV dataset -> train / test sets ready for the 6 models.

Steps
  1. load      : read the CSV(s) produced by extractor/build_dataset.py
  2. clean     : keep only the 35 model features (no IP, port, time),
                 replace inf/NaN, check the labels
  3. split     : train / test BY SESSION. Whole recordings go to the test set,
                 so the models are tested on traffic they have never seen
                 (a random row split would put almost identical flows of the
                 same attack in both sets and give falsely perfect scores)
  4. balance   : cap the number of training rows per class (SYN flood alone
                 produces ~10x more flows than normal traffic); optional SMOTE
                 for small classes. The test set keeps its real distribution.
  5. transform : log(1 + x) then standardisation, fitted on the TRAIN set only.
                 Saved with the data so the live IDS applies exactly the same
                 transformation.

    .venv\\Scripts\\python.exe -m ml.prepare data/csv/dataset.csv
    .venv\\Scripts\\python.exe -m ml.prepare data/csv/dataset.csv --cap 20000 --smote
"""
import argparse
import os
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from extractor.flow_extractor import FEATURE_COLUMNS  # noqa: E402

CLASSES = ["Normal", "PortScan", "SYN_Flood", "HTTP_Flood"]   # label -> index 0..3
DEFAULT_OUT = "data/prepared/prepared.joblib"
SEED = 42


# --------------------------------------------------------------------- 1. load
def load(paths):
    df = pd.concat([pd.read_csv(p) for p in paths], ignore_index=True)
    missing = [c for c in FEATURE_COLUMNS + ["label", "session"] if c not in df.columns]
    if missing:
        sys.exit(f"Columns missing in the CSV: {missing}")
    return df


# -------------------------------------------------------------------- 2. clean
def clean(df):
    unknown = set(df["label"]) - set(CLASSES)
    if unknown:
        sys.exit(f"Unknown labels: {unknown} (expected {CLASSES})")
    X = df[FEATURE_COLUMNS].apply(pd.to_numeric, errors="coerce")
    bad = int((~np.isfinite(X.to_numpy(dtype=float))).sum())
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0.0).clip(lower=0.0)
    out = X.astype("float64")
    out["label"] = df["label"].to_numpy()
    out["session"] = df["session"].to_numpy()
    return out, bad


# -------------------------------------------------------------------- 3. split
def session_class(labels):
    attacks = set(labels) - {"Normal"}
    return attacks.pop() if len(attacks) == 1 else "Normal"


def split_by_session(df, test_sessions=None, seed=SEED):
    """
    One whole session per class goes to the test set (or the ones given).
    Falls back to a stratified random split if a class has a single session
    (pilot data) and says so: scores are then optimistic.
    """
    sessions = df.groupby("session")["label"].agg(session_class)
    rng = np.random.default_rng(seed)
    if test_sessions:
        chosen = [s if s.endswith(".pcap") else f"{s}.pcap" for s in test_sessions]
        unknown = set(chosen) - set(sessions.index)
        if unknown:
            sys.exit(f"Unknown test sessions: {unknown}")
    else:
        chosen = []
        for cls in CLASSES:
            names = sorted(sessions[sessions == cls].index)
            if len(names) < 2:
                print(f"  ! class {cls} has {len(names)} session(s): cannot test on unseen "
                      "sessions -> stratified random split (scores will be optimistic)")
                tr, te = train_test_split(df.index, test_size=0.3, random_state=seed,
                                          stratify=df["label"])
                return df.loc[tr], df.loc[te], "random"
            chosen.append(names[rng.integers(len(names))])
    test_mask = df["session"].isin(chosen)
    return df[~test_mask], df[test_mask], "session"


# ------------------------------------------------------------------ 4. balance
def balance(train, cap, smote, seed=SEED):
    """Cap every class at `cap` rows (random sample, all sessions kept); optional SMOTE."""
    parts = []
    for cls, g in train.groupby("label"):
        parts.append(g.sample(n=cap, random_state=seed) if len(g) > cap else g)
    train = pd.concat(parts).sample(frac=1.0, random_state=seed)
    X, y, groups = train[FEATURE_COLUMNS], train["label"], train["session"]
    if smote:
        from imblearn.over_sampling import SMOTE
        target = min(cap, y.value_counts().max())
        counts = y.value_counts()
        strategy = {c: target for c in counts.index if counts[c] < target}
        if strategy:
            k = max(1, min(5, counts[list(strategy)].min() - 1))
            X_res, y_res = SMOTE(sampling_strategy=strategy, k_neighbors=k,
                                 random_state=seed).fit_resample(X, y)
            new = len(X_res) - len(X)
            groups = pd.concat([groups, pd.Series(["SMOTE"] * new)], ignore_index=True)
            X, y = X_res, y_res
    return X.reset_index(drop=True), y.reset_index(drop=True), groups.reset_index(drop=True)


# ---------------------------------------------------------------- 5. transform
def make_transformer():
    """log(1+x) tames huge counts/rates (1 vs 100 000 pkt/s), then mean 0 / std 1."""
    return Pipeline([
        ("log1p", FunctionTransformer(np.log1p, feature_names_out="one-to-one")),
        ("scale", StandardScaler()),
    ])


# ---------------------------------------------------------------------- main
def prepare(paths, cap=20000, smote=False, test_sessions=None, out=DEFAULT_OUT, verbose=True):
    log = print if verbose else (lambda *a, **k: None)
    df = load(paths)
    log(f"1. Loaded {len(df)} flows, {df['session'].nunique()} sessions from {', '.join(paths)}")

    df, bad = clean(df)
    log(f"2. Cleaned: {len(FEATURE_COLUMNS)} features kept, {bad} non-finite values replaced by 0")
    dup = int(df.duplicated(subset=FEATURE_COLUMNS + ["label"]).sum())
    log(f"   {dup} flows have an identical twin (normal for floods: identical packets)")

    train, test, mode = split_by_session(df, test_sessions)
    log(f"3. Split ({mode}): train {len(train)} flows / test {len(test)} flows")
    if mode == "session":
        log(f"   test sessions: {sorted(test['session'].unique())}")

    X_train, y_train_lbl, groups = balance(train, cap, smote)
    log(f"4. Balanced train set (cap {cap}{', SMOTE' if smote else ''}): {len(X_train)} flows")

    tf = make_transformer()
    X_train_t = tf.fit_transform(X_train)
    X_test_t = tf.transform(test[FEATURE_COLUMNS])
    log("5. Transformed: log(1+x) + standardisation (fitted on train only)")

    to_idx = {c: i for i, c in enumerate(CLASSES)}
    data = {
        "X_train": X_train_t, "y_train": y_train_lbl.map(to_idx).to_numpy(),
        "X_test": X_test_t, "y_test": test["label"].map(to_idx).to_numpy(),
        "groups_train": groups.to_numpy(),          # session of each training row (CV by session)
        "test_sessions": test["session"].to_numpy(),
        "classes": CLASSES, "features": FEATURE_COLUMNS,
        "transformer": tf,                          # reused by the live IDS
        "split_mode": mode, "sources": list(paths),
    }
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    joblib.dump(data, out)

    table = pd.DataFrame({
        "dataset": df["label"].value_counts(),
        "train (balanced)": y_train_lbl.value_counts(),
        "test": test["label"].value_counts(),
    }).reindex(CLASSES).fillna(0).astype(int)
    log("\nFlows per class:")
    log(table.to_string())
    log(f"\nSaved {out}")
    return data


def main(argv=None):
    p = argparse.ArgumentParser(description="CSV dataset -> prepared train/test sets")
    p.add_argument("csv", nargs="+", help="dataset CSV file(s)")
    p.add_argument("--cap", type=int, default=20000, help="max training rows per class")
    p.add_argument("--smote", action="store_true", help="oversample small classes up to the cap")
    p.add_argument("--test-sessions", nargs="+", help="sessions to use as test set (default: 1 per class)")
    p.add_argument("--out", default=DEFAULT_OUT)
    args = p.parse_args(argv)
    prepare(args.csv, args.cap, args.smote, args.test_sessions, args.out)


if __name__ == "__main__":
    main()
