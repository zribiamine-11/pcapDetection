"""
Train and compare the 6 classifiers of the plan: KNN, RF, DT, XGBoost, SVM, NB.

For every model
  1. hyper-parameters tuned by cross-validation on the TRAIN set
     (folds by session, score = macro F1, i.e. every class counts the same)
  2. evaluated once on the TEST set (sessions never seen during training)
  3. measured: accuracy, precision, recall, F1 (macro and per class),
     false-alarm rate on Normal traffic, attack detection rate,
     training time and prediction time per flow (matters for real time)

Output (ml/results/)
  comparison.csv / comparison.md   the comparison table
  report_<model>.txt               per-class report
  confusion_<model>.png            confusion matrices
  comparison.png                   bar chart of the scores
and ml/models/best_model.joblib    best model + transformation, used by the IDS

    .venv\\Scripts\\python.exe -m ml.train data/prepared/prepared.joblib
    .venv\\Scripts\\python.exe -m ml.train data/prepared/prepared.joblib --fast      # no tuning
    .venv\\Scripts\\python.exe -m ml.train data/prepared/prepared.joblib --only RF XGB
"""
import argparse
import os
import time
import warnings

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,  # noqa: E402
                             f1_score, precision_score, recall_score)
from sklearn.model_selection import GridSearchCV, StratifiedGroupKFold, StratifiedKFold  # noqa: E402
from sklearn.naive_bayes import GaussianNB  # noqa: E402
from sklearn.neighbors import KNeighborsClassifier  # noqa: E402
from sklearn.svm import SVC  # noqa: E402
from sklearn.tree import DecisionTreeClassifier  # noqa: E402
from xgboost import XGBClassifier  # noqa: E402

SEED = 42
RESULTS_DIR = "ml/results"
BEST_MODEL = "ml/models/best_model.joblib"
SVM_MAX_ROWS = 20000      # SVC training time grows ~quadratically with rows
TIE = 0.005               # F1 difference considered a tie -> the faster model wins


def model_zoo(n_classes):
    """name -> (estimator, grid of hyper-parameters to try)"""
    return {
        "KNN": (KNeighborsClassifier(n_jobs=-1),
                {"n_neighbors": [3, 5, 11], "weights": ["uniform", "distance"]}),
        "RF": (RandomForestClassifier(class_weight="balanced", n_jobs=-1, random_state=SEED),
               {"n_estimators": [100, 200], "max_depth": [None, 20]}),
        "DT": (DecisionTreeClassifier(class_weight="balanced", random_state=SEED),
               {"max_depth": [None, 10, 20], "min_samples_leaf": [1, 5]}),
        "XGB": (XGBClassifier(objective="multi:softprob", num_class=n_classes, tree_method="hist",
                              n_jobs=-1, random_state=SEED, verbosity=0),
                {"n_estimators": [200], "max_depth": [4, 8], "learning_rate": [0.1, 0.3]}),
        "SVM": (SVC(kernel="rbf", class_weight="balanced", random_state=SEED),
                {"C": [1, 10], "gamma": ["scale"]}),
        "NB": (GaussianNB(),
               {"var_smoothing": [1e-9, 1e-7, 1e-5]}),
    }


def cv_splitter(data):
    """Folds by session when possible, so tuning is also done on unseen sessions."""
    y, groups = data["y_train"], data["groups_train"]
    if data["split_mode"] == "session":
        per_class = pd.Series(groups).groupby(y).nunique()
        n = int(min(3, per_class.min()))
        if n >= 2:
            return StratifiedGroupKFold(n_splits=n, shuffle=True, random_state=SEED), groups, f"{n}-fold by session"
    return StratifiedKFold(n_splits=3, shuffle=True, random_state=SEED), None, "3-fold stratified"


def subsample(X, y, groups, max_rows):
    if len(y) <= max_rows:
        return X, y, groups
    rng = np.random.default_rng(SEED)
    idx = np.sort(rng.choice(len(y), size=max_rows, replace=False))
    return X[idx], y[idx], (groups[idx] if groups is not None else None)


def evaluate(name, model, data, fit_time, cv_score, params):
    X_test, y_test, classes = data["X_test"], data["y_test"], data["classes"]
    t0 = time.perf_counter()
    pred = model.predict(X_test)
    pred_time = time.perf_counter() - t0
    labels = list(range(len(classes)))
    normal = classes.index("Normal")
    is_normal, said_attack = y_test == normal, pred != normal
    f1_per_class = f1_score(y_test, pred, labels=labels, average=None, zero_division=0)
    row = {
        "model": name,
        "accuracy": accuracy_score(y_test, pred),
        "precision_macro": precision_score(y_test, pred, labels=labels, average="macro", zero_division=0),
        "recall_macro": recall_score(y_test, pred, labels=labels, average="macro", zero_division=0),
        "f1_macro": f1_score(y_test, pred, labels=labels, average="macro", zero_division=0),
        **{f"f1_{c}": f for c, f in zip(classes, f1_per_class)},
        # share of normal flows raised as attacks (false alarms)
        "false_alarm_rate": float(said_attack[is_normal].mean()) if is_normal.any() else 0.0,
        # share of attack flows detected as an attack (any attack class)
        "detection_rate": float(said_attack[~is_normal].mean()) if (~is_normal).any() else 0.0,
        "cv_f1_macro": cv_score,
        "train_time_s": fit_time,
        "predict_us_per_flow": pred_time / max(len(y_test), 1) * 1e6,
        "params": params,
    }
    report = classification_report(y_test, pred, labels=labels, target_names=classes,
                                    digits=4, zero_division=0)
    cm = confusion_matrix(y_test, pred, labels=labels)
    return row, report, cm


def plot_confusion(name, cm, classes, path):
    norm = cm / np.maximum(cm.sum(axis=1, keepdims=True), 1)
    fig, ax = plt.subplots(figsize=(5.5, 4.5))
    im = ax.imshow(norm, cmap="Blues", vmin=0, vmax=1)
    ax.set_xticks(range(len(classes)), classes, rotation=30, ha="right")
    ax.set_yticks(range(len(classes)), classes)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("True")
    ax.set_title(f"{name} - confusion matrix (row %)")
    for i in range(len(classes)):
        for j in range(len(classes)):
            ax.text(j, i, f"{norm[i, j]:.1%}\n({cm[i, j]})", ha="center", va="center", fontsize=8,
                    color="white" if norm[i, j] > 0.5 else "black")
    fig.colorbar(im, ax=ax, fraction=0.046)
    fig.tight_layout()
    fig.savefig(path, dpi=120)
    plt.close(fig)


def plot_comparison(table, path):
    metrics = ["accuracy", "f1_macro", "recall_macro", "detection_rate"]
    ax = table.set_index("model")[metrics].plot.bar(figsize=(9, 4.5), ylim=(0, 1.05), rot=0)
    ax.set_title("Model comparison on unseen test sessions")
    ax.legend(loc="lower right")
    ax.figure.tight_layout()
    ax.figure.savefig(path, dpi=120)
    plt.close(ax.figure)


def pick_best(table):
    """Highest macro F1; among models within TIE of it, the fastest predictor."""
    top = table["f1_macro"].max()
    close = table[table["f1_macro"] >= top - TIE]
    return close.sort_values("predict_us_per_flow").iloc[0]["model"]


def train_all(prepared, only=None, fast=False, results_dir=RESULTS_DIR, best_path=BEST_MODEL, choose=None):
    data = joblib.load(prepared)
    os.makedirs(results_dir, exist_ok=True)
    classes = data["classes"]
    cv, cv_groups, cv_desc = cv_splitter(data)
    print(f"Train {data['X_train'].shape[0]} flows, test {data['X_test'].shape[0]} flows, "
          f"{len(data['features'])} features, split={data['split_mode']}, CV={cv_desc}")
    if data["split_mode"] != "session":
        print("! Random split (not by session): scores are optimistic, use them only to test the code.")

    rows, fitted = [], {}
    for name, (estimator, grid) in model_zoo(len(classes)).items():
        if only and name not in only:
            continue
        X, y, g = data["X_train"], data["y_train"], cv_groups
        if name == "SVM":
            X, y, g = subsample(X, y, g, SVM_MAX_ROWS)
        print(f"\n== {name}: {len(y)} training flows" + ("" if fast else f", grid {grid}"))
        t0 = time.perf_counter()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            if fast:
                model = estimator.fit(X, y)
                cv_score, params = float("nan"), "default"
            else:
                search = GridSearchCV(estimator, grid, scoring="f1_macro", cv=cv, n_jobs=1, refit=True)
                search.fit(X, y, groups=g)
                model, cv_score, params = search.best_estimator_, search.best_score_, str(search.best_params_)
        fit_time = time.perf_counter() - t0
        row, report, cm = evaluate(name, model, data, fit_time, cv_score, params)
        rows.append(row)
        fitted[name] = model
        print(f"   best params {params} | CV F1 {cv_score:.4f} | test F1 {row['f1_macro']:.4f} | "
              f"false alarms {row['false_alarm_rate']:.2%} | {row['predict_us_per_flow']:.1f} us/flow | "
              f"{fit_time:.1f}s")
        with open(os.path.join(results_dir, f"report_{name}.txt"), "w") as f:
            f.write(f"{name}  params={params}\n\n{report}\nconfusion matrix (rows=true, cols=pred, "
                    f"order={classes}):\n{cm}\n")
        plot_confusion(name, cm, classes, os.path.join(results_dir, f"confusion_{name}.png"))

    table = pd.DataFrame(rows).sort_values("f1_macro", ascending=False).reset_index(drop=True)
    table.to_csv(os.path.join(results_dir, "comparison.csv"), index=False)
    shown = table.drop(columns=["params"]).round(4)
    with open(os.path.join(results_dir, "comparison.md"), "w") as f:
        f.write(f"Test set: {data['X_test'].shape[0]} flows, split = {data['split_mode']}\n\n")
        try:
            f.write(shown.to_markdown(index=False))
        except ImportError:                      # optional "tabulate" package not installed
            f.write(shown.to_string(index=False))
    plot_comparison(table, os.path.join(results_dir, "comparison.png"))

    best = pick_best(table)
    if choose:
        if choose not in fitted:
            raise SystemExit(f"--choose {choose}: this model was not trained in this run")
        print(f"\nAutomatic pick: {best}; using {choose} (chosen with --choose)")
        best = choose
    os.makedirs(os.path.dirname(best_path), exist_ok=True)
    joblib.dump({
        "name": best, "model": fitted[best], "transformer": data["transformer"],
        "features": data["features"], "classes": classes,
        "metrics": table[table["model"] == best].iloc[0].to_dict(),
        "trained_on": data["sources"], "split_mode": data["split_mode"],
    }, best_path)

    cols = ["model", "accuracy", "f1_macro", "false_alarm_rate", "detection_rate",
            "train_time_s", "predict_us_per_flow"]
    print("\n" + table[cols].round(4).to_string(index=False))
    print(f"\nBest model: {best}  -> saved to {best_path}")
    print(f"Results in {results_dir}/")
    return table, best


def main(argv=None):
    p = argparse.ArgumentParser(description="Train and compare KNN, RF, DT, XGB, SVM, NB")
    p.add_argument("prepared", nargs="?", default="data/prepared/prepared.joblib")
    p.add_argument("--only", nargs="+", choices=["KNN", "RF", "DT", "XGB", "SVM", "NB"])
    p.add_argument("--fast", action="store_true", help="default hyper-parameters, no tuning")
    p.add_argument("--results", default=RESULTS_DIR)
    p.add_argument("--best", default=BEST_MODEL)
    p.add_argument("--choose", choices=["KNN", "RF", "DT", "XGB", "SVM", "NB"],
                   help="save this model for the IDS instead of the automatic pick")
    args = p.parse_args(argv)
    train_all(args.prepared, args.only, args.fast, args.results, args.best, args.choose)


if __name__ == "__main__":
    main()
