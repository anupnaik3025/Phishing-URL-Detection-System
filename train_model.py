"""Train and compare URL-only phishing classifiers."""
from pathlib import Path
import json
import random
import re
import sys
import joblib
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from sklearn.ensemble import (
    ExtraTreesClassifier,
    HistGradientBoostingClassifier,
    RandomForestClassifier,
)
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

BENIGN_WORDS = (
    "about", "docs", "guide", "blog", "news", "articles", "overview", "projects",
    "python", "machine", "learning", "tutorial", "reference", "library", "questions",
    "release", "notes", "getting", "started", "profile", "products", "catalog",
    "research", "science", "history", "system", "detection", "analysis", "feed",
    "models", "building", "parse", "url", "author", "engineering", "portal",
)
BENIGN_SUBDOMAINS = (
    "", "", "", "docs.", "en.", "blog.", "support.", "app.", "mail.", "accounts.",
    "colab.research.", "en.m.",
)


def find_column(columns, candidates):
    lookup = {str(c).strip().lower(): c for c in columns}
    for candidate in candidates:
        if candidate in lookup:
            return lookup[candidate]
    return None


def augment_legitimate_training_urls(legitimate_urls: list[str], sample_size: int = 120_000, seed: int = 42) -> list[str]:
    """Generate realistic path, query, and subdomain variants from legitimate training domains.

    UCI PhiUSIIL stores legitimate samples exclusively as bare `https://www.<domain>` homepages.
    Augmenting only the training split prevents models from equating any path, query, or non-www
    domain with phishing.
    """
    rng = random.Random(seed)
    sampled = rng.choices(legitimate_urls, k=sample_size)
    augmented = []
    for url in sampled:
        domain = re.sub(r"^https?://(www\.)?", "", url).rstrip("/")
        sub = rng.choice(BENIGN_SUBDOMAINS)
        www = "www." if (not sub and rng.random() < 0.45) else ""
        w1, w2, w3, w4 = rng.sample(BENIGN_WORDS, 4)
        year = rng.randint(2019, 2026)
        item_id = rng.randint(100, 999999)
        user_num = rng.randint(10, 9999)
        pattern = rng.choice([
            "",
            f"/{w1}",
            f"/{w1}",
            f"/@{w1}",
            f"/@{w1}/{w2}-{w3}-{w4}",
            f"/{w1}/{w2}-{w3}",
            f"/{w1}{user_num}/{w2}-{w3}-{w4}-{w1}",
            f"/in/{w1}-{w2}",
            f"/in/{w1}-{w2}-{w3}",
            f"/in/{w1}-{w2}-{user_num}",
            f"/r/{w1}",
            f"/{year}/{rng.randint(1, 12):02d}/{w1}-{w2}",
            f"/3/library/{w1}.{w2}.html",
            f"/v{rng.randint(1, 4)}/api/{w1}.html",
            f"/questions/{item_id}/{w1}-{w2}-{w3}",
            f"/questions/{item_id}/{w1}-{w2}?page={rng.randint(1, 5)}",
            f"/item?id={item_id}",
            f"/search?q={w1}+{w2}",
            f"/watch?v=dQw4w{item_id}",
            f"/dp/{''.join(rng.choices('ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', k=10))}",
            f"/wiki/{w1.capitalize()}_{w2}",
        ])
        augmented.append(f"https://{sub}{www}{domain}{pattern}")
    return augmented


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
    urls_train, urls_test, y_train, y_test = train_test_split(
        clean[url_col].tolist(), y.tolist(), test_size=0.20, random_state=42, stratify=y
    )

    legitimate_train = [u for u, label in zip(urls_train, y_train) if label == 0]
    augmented_legitimate = augment_legitimate_training_urls(legitimate_train)
    train_urls_balanced = urls_train + augmented_legitimate
    y_train_balanced = y_train + [0] * len(augmented_legitimate)

    print(f"Extracting features for {len(train_urls_balanced):,} training URLs and {len(urls_test):,} test URLs...")
    X_train = transform_urls(train_urls_balanced)
    X_test = transform_urls(urls_test)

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
        "Hist Gradient Boosting": HistGradientBoostingClassifier(
            max_iter=300, learning_rate=0.08, max_leaf_nodes=63,
            random_state=42,
        ),
    }

    results = {}
    best_name, best_model, best_f1 = None, None, -1
    for name, model in candidates.items():
        print(f"Training {name}...")
        model.fit(X_train, y_train_balanced)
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
    if hasattr(best_model, "n_jobs"):
        # Avoid thread-pool overhead and sklearn parallel warnings during single-URL web inference.
        best_model.set_params(n_jobs=1)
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
        "augmented_legitimate_train_rows": int(len(augmented_legitimate)),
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
