"""Train and compare URL-only phishing classifiers."""
from pathlib import Path
import json
import sys
import joblib
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, classification_report, ConfusionMatrixDisplay,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from feature_extractor import transform_urls, FEATURE_COLUMNS

ROOT = Path(__file__).resolve().parent
DATA_PATH = ROOT / "data" / "raw" / "phiusiil.csv"
MODEL_DIR = ROOT / "models"
REPORT_DIR = ROOT / "reports"

def find_column(columns, candidates):
    lookup = {str(c).strip().lower(): c for c in columns}
    for candidate in candidates:
        if candidate in lookup:
            return lookup[candidate]
    return None

def main():
    if not DATA_PATH.exists():
        print("Dataset not found. First run: python download_dataset.py")
        sys.exit(1)

    df = pd.read_csv(DATA_PATH, low_memory=False)
    url_col = find_column(df.columns, ["url", "uri"])
    label_col = find_column(df.columns, ["label", "status", "class", "result"])
    if url_col is None or label_col is None:
        raise ValueError(f"Could not locate URL and label columns. Found: {list(df.columns)}")

    clean = df[[url_col, label_col]].dropna().copy()
    clean[url_col] = clean[url_col].astype(str).str.strip()
    clean = clean[clean[url_col].str.len() > 0]
    clean[label_col] = pd.to_numeric(clean[label_col], errors="coerce")
    clean = clean.dropna(subset=[label_col])
    clean = clean.drop_duplicates(subset=[url_col])

    # UCI PhiUSIIL: label 1 = legitimate, 0 = phishing.
    # Convert to project convention: 1 = phishing, 0 = legitimate.
    y = (clean[label_col].astype(int) == 0).astype(int)
    X = transform_urls(clean[url_col].tolist())

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    candidates = {
        "Logistic Regression": Pipeline([
            ("scaler", StandardScaler()),
            ("model", LogisticRegression(max_iter=1200, class_weight="balanced")),
        ]),
        "Random Forest": RandomForestClassifier(
            n_estimators=250, max_depth=None, min_samples_leaf=2,
            class_weight="balanced_subsample", random_state=42, n_jobs=-1,
        ),
        "Extra Trees": ExtraTreesClassifier(
            n_estimators=250, min_samples_leaf=2,
            class_weight="balanced", random_state=42, n_jobs=-1,
        ),
    }

    results = {}
    best_name, best_model, best_f1 = None, None, -1
    for name, model in candidates.items():
        print(f"Training {name}...")
        model.fit(X_train, y_train)
        predictions = model.predict(X_test)
        probabilities = model.predict_proba(X_test)[:, 1] if hasattr(model, "predict_proba") else None
        metrics = {
            "accuracy": float(accuracy_score(y_test, predictions)),
            "precision": float(precision_score(y_test, predictions, zero_division=0)),
            "recall": float(recall_score(y_test, predictions, zero_division=0)),
            "f1": float(f1_score(y_test, predictions, zero_division=0)),
            "roc_auc": float(roc_auc_score(y_test, probabilities)) if probabilities is not None else None,
        }
        results[name] = metrics
        print(name, metrics)
        if metrics["f1"] > best_f1:
            best_name, best_model, best_f1 = name, model, metrics["f1"]

    MODEL_DIR.mkdir(exist_ok=True)
    REPORT_DIR.mkdir(exist_ok=True)
    joblib.dump({
        "model": best_model,
        "feature_columns": FEATURE_COLUMNS,
        "model_name": best_name,
        "positive_label": "phishing",
        "negative_label": "legitimate",
    }, MODEL_DIR / "phishing_model.joblib")

    best_predictions = best_model.predict(X_test)
    report = {
        "dataset": "UCI PhiUSIIL Phishing URL Dataset (ID 967)",
        "rows_used": int(len(clean)),
        "url_only_features": FEATURE_COLUMNS,
        "feature_count": len(FEATURE_COLUMNS),
        "positive_class": "phishing (converted from UCI label 0)",
        "negative_class": "legitimate (converted from UCI label 1)",
        "selected_model": best_name,
        "model_comparison": results,
        "classification_report": classification_report(
            y_test, best_predictions, target_names=["Legitimate", "Phishing"],
            output_dict=True, zero_division=0,
        ),
        "test_rows": int(len(y_test)),
        "warning": "Offline dataset evaluation is not a guarantee of real-world detection performance."
    }
    (REPORT_DIR / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    fig, ax = plt.subplots(figsize=(6, 5))
    ConfusionMatrixDisplay.from_predictions(
        y_test, best_predictions, display_labels=["Legitimate", "Phishing"],
        cmap="Blues", ax=ax, colorbar=False,
    )
    ax.set_title(f"Confusion Matrix — {best_name}")
    fig.tight_layout()
    fig.savefig(REPORT_DIR / "confusion_matrix.png", dpi=160)
    plt.close(fig)

    print("\nTraining complete.")
    print(f"Selected model: {best_name}")
    print(f"Model saved: {MODEL_DIR / 'phishing_model.joblib'}")
    print(f"Metrics saved: {REPORT_DIR / 'metrics.json'}")

if __name__ == "__main__":
    main()
