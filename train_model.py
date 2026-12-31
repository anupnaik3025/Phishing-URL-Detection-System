"""Train and compare stacked URL-only phishing classifiers across multi-source datasets."""
from pathlib import Path
import inspect
import json
import random
import re
import sys
import joblib
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from sklearn.ensemble import (
    ExtraTreesClassifier,
    HistGradientBoostingClassifier,
    RandomForestClassifier,
)
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, classification_report, ConfusionMatrixDisplay,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from feature_extractor import FEATURE_COLUMNS, canonical_url_text, safe_urlsplit, transform_urls

ROOT = Path(__file__).resolve().parent
RAW_DIR = ROOT / "data" / "raw"
DATA_PATH = RAW_DIR / "phiusiil.csv"
OPENPHISH_PATH = RAW_DIR / "openphish.txt"
PHISHING_ARMY_PATH = RAW_DIR / "phishing_army.txt"
TRANCO_PATH = RAW_DIR / "tranco_top1m.csv"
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
    "library.", "research.", "portal.", "colab.research.", "en.m.",
)
PHISH_SAMPLE_PATHS = (
    "", "/", "/login", "/signin", "/verify/account", "/secure/update",
    "/auth/confirm.php", "/portal/billing/password", "/webscr?cmd=_login",
)


def _make_logistic_regression(c_value: float = 1.0, **kwargs) -> LogisticRegression:
    params = inspect.signature(LogisticRegression).parameters
    if "alpha" in params:
        return LogisticRegression(alpha=1.0 / c_value, **kwargs)
    return LogisticRegression(C=c_value, **kwargs)


def find_column(columns, candidates):
    lookup = {str(c).strip().lower(): c for c in columns}
    for candidate in candidates:
        if candidate in lookup:
            return lookup[candidate]
    return None


def augment_legitimate_training_urls(legitimate_urls: list[str], sample_size: int = 80_000, seed: int = 42) -> list[str]:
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


def _load_threat_feeds() -> tuple[set[str], set[str], list[str], list[str]]:
    """Load OpenPhish active URLs and PhishingArmy blocklisted domains."""
    openphish_urls: list[str] = []
    threat_domains: set[str] = set()

    if OPENPHISH_PATH.exists():
        for line in OPENPHISH_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
            url = line.strip()
            if url and not url.startswith("#"):
                openphish_urls.append(url)
                host = safe_urlsplit(url)["host_no_www"]
                if host:
                    threat_domains.add(host)

    phishing_army_domains: list[str] = []
    if PHISHING_ARMY_PATH.exists():
        for line in PHISHING_ARMY_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
            dom = line.strip().lower()
            if dom and not dom.startswith("#") and "." in dom:
                phishing_army_domains.append(dom)
                threat_domains.add(dom)

    return set(u.rstrip("/") for u in openphish_urls), threat_domains, openphish_urls, phishing_army_domains


def _load_tranco_domains(threat_domains: set[str], max_rank_for_sampling: int = 100_000) -> tuple[set[str], tuple[str, ...], list[str]]:
    """Load Tranco top domains, excluding any domain present in threat feeds."""
    trusted_domains: set[str] = set()
    top_brand_labels: list[str] = []
    sampled_domains: list[str] = []

    if not TRANCO_PATH.exists():
        return trusted_domains, (), sampled_domains

    for line in TRANCO_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
        parts = line.strip().split(",", 1)
        if len(parts) != 2:
            continue
        try:
            rank = int(parts[0])
        except ValueError:
            continue
        dom = parts[1].strip().lower()
        if not dom or dom in threat_domains:
            continue
        if rank <= 50_000:
            trusted_domains.add(dom)
        if rank <= 500 and len(dom.split(".")[0]) >= 6:
            top_brand_labels.append(dom)
        if rank <= max_rank_for_sampling:
            sampled_domains.append(dom)

    return trusted_domains, tuple(top_brand_labels), sampled_domains


def _domain_to_phish_urls(domains: list[str], seed: int) -> list[str]:
    rng = random.Random(seed)
    urls = []
    for dom in domains:
        scheme = "http" if rng.random() < 0.65 else "https"
        path = rng.choice(PHISH_SAMPLE_PATHS)
        urls.append(f"{scheme}://{dom}{path}")
    return urls


def _evaluate(model, X, y_true) -> dict:
    predictions = model.predict(X)
    probabilities = model.predict_proba(X)[:, 1] if hasattr(model, "predict_proba") else None
    return {
        "accuracy": float(accuracy_score(y_true, predictions)),
        "precision": float(precision_score(y_true, predictions, zero_division=0)),
        "recall": float(recall_score(y_true, predictions, zero_division=0)),
        "f1": float(f1_score(y_true, predictions, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, probabilities)) if probabilities is not None else None,
    }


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
    y_phi = (clean[label_col].astype(int) == 0).astype(int)
    phi_train_u, phi_test_u, phi_train_y, phi_test_y = train_test_split(
        clean[url_col].tolist(), y_phi.tolist(), test_size=0.20, random_state=42, stratify=y_phi
    )

    openphish_set, threat_domains, openphish_list, phishing_army_list = _load_threat_feeds()
    trusted_domains, top_brand_labels, tranco_sampled = _load_tranco_domains(threat_domains)

    rng = random.Random(42)
    extra_train_u: list[str] = []
    extra_train_y: list[int] = []
    extra_test_u: list[str] = []
    extra_test_y: list[int] = []

    if openphish_list:
        op_tr, op_te = train_test_split(openphish_list, test_size=0.20, random_state=42)
        extra_train_u.extend(op_tr)
        extra_train_y.extend([1] * len(op_tr))
        extra_test_u.extend(op_te)
        extra_test_y.extend([1] * len(op_te))

    if phishing_army_list:
        pa_subset = rng.sample(phishing_army_list, min(40_000, len(phishing_army_list)))
        pa_tr, pa_te = train_test_split(pa_subset, test_size=0.20, random_state=42)
        pa_tr_urls = _domain_to_phish_urls(pa_tr, seed=42)
        pa_te_urls = _domain_to_phish_urls(pa_te, seed=43)
        extra_train_u.extend(pa_tr_urls)
        extra_train_y.extend([1] * len(pa_tr_urls))
        extra_test_u.extend(pa_te_urls)
        extra_test_y.extend([1] * len(pa_te_urls))

    if tranco_sampled:
        # Include top 10,000 domains plus a uniform sample across ranks 10,001..100,000.
        top10k = tranco_sampled[:10_000]
        rest = rng.sample(tranco_sampled[10_000:], min(40_000, max(len(tranco_sampled) - 10_000, 0)))
        tranco_subset = top10k + rest
        tr_tr, tr_te = train_test_split(tranco_subset, test_size=0.20, random_state=42)
        tr_tr_bare = [f"https://{d}" if i % 2 == 0 else f"https://www.{d}" for i, d in enumerate(tr_tr)]
        tr_tr_aug = augment_legitimate_training_urls(tr_tr_bare, sample_size=40_000, seed=77)
        tr_te_urls = [f"https://{d}" if i % 2 == 0 else f"https://www.{d}" for i, d in enumerate(tr_te)]
        extra_train_u.extend(tr_tr_bare + tr_tr_aug)
        extra_train_y.extend([0] * (len(tr_tr_bare) + len(tr_tr_aug)))
        extra_test_u.extend(tr_te_urls)
        extra_test_y.extend([0] * len(tr_te_urls))

    phi_legitimate_train = [u for u, label in zip(phi_train_u, phi_train_y) if label == 0]
    phi_augmented_legitimate = augment_legitimate_training_urls(phi_legitimate_train, sample_size=80_000, seed=42)

    train_urls_all = phi_train_u + phi_augmented_legitimate + extra_train_u
    train_y_all = phi_train_y + [0] * len(phi_augmented_legitimate) + extra_train_y
    test_urls_all = phi_test_u + extra_test_u
    test_y_all = phi_test_y + extra_test_y

    print(
        f"Extracting features for {len(train_urls_all):,} training URLs "
        f"and {len(test_urls_all):,} held-out test URLs ({len(phi_test_u):,} PhiUSIIL + {len(extra_test_u):,} multi-source)..."
    )
    train_y_arr = np.array(train_y_all)
    train_texts = [canonical_url_text(u) for u in train_urls_all]
    phi_test_texts = [canonical_url_text(u) for u in phi_test_u]
    all_test_texts = [canonical_url_text(u) for u in test_urls_all]

    print("Training character n-gram TF-IDF classifier...")
    text_vectorizer = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        min_df=5,
        max_features=35_000,
        sublinear_tf=True,
        dtype=np.float32,
    )
    X_tfidf_train = text_vectorizer.fit_transform(train_texts)
    X_tfidf_phi = text_vectorizer.transform(phi_test_texts)
    X_tfidf_all = text_vectorizer.transform(all_test_texts)

    text_clf = SGDClassifier(loss="log_loss", alpha=1e-5, max_iter=50, tol=1e-3, random_state=42)
    text_clf.fit(X_tfidf_train, train_y_arr)
    char_prob_phi = text_clf.predict_proba(X_tfidf_phi)[:, 1]
    char_prob_all = text_clf.predict_proba(X_tfidf_all)[:, 1]

    X_train = transform_urls(train_urls_all)
    X_test_phi = transform_urls(phi_test_u)
    X_test_all = transform_urls(test_urls_all)
    full_feature_columns = list(X_train.columns)
    text_weight = 0.25

    candidates = {
        "Logistic Regression": Pipeline([
            ("scaler", StandardScaler()),
            ("model", _make_logistic_regression(1.0, max_iter=1200, class_weight="balanced")),
        ]),
        "Random Forest": RandomForestClassifier(
            n_estimators=150, max_depth=24, min_samples_leaf=2,
            random_state=42, n_jobs=-1,
        ),
        "Extra Trees": ExtraTreesClassifier(
            n_estimators=150, max_depth=24, min_samples_leaf=2,
            random_state=42, n_jobs=-1,
        ),
        "Hist Gradient Boosting": HistGradientBoostingClassifier(
            max_iter=420, learning_rate=0.07, max_leaf_nodes=95,
            random_state=42,
        ),
    }

    results = {}
    phi_results = {}
    best_name, best_model, best_f1 = None, None, -1.0
    for name, model in candidates.items():
        print(f"Training {name}...")
        model.fit(X_train, train_y_all)
        metrics_all = _evaluate(model, X_test_all, test_y_all)
        metrics_phi = _evaluate(model, X_test_phi, phi_test_y)
        results[name] = metrics_all
        phi_results[name] = metrics_phi
        print(f"{name} (multi-source): {metrics_all}")
        print(f"{name} (PhiUSIIL):     {metrics_phi}")
        if metrics_all["f1"] > best_f1:
            best_name, best_model, best_f1 = name, model, metrics_all["f1"]

    # Evaluate late-fusion blend of best tabular model + character n-gram classifier
    if hasattr(best_model, "predict_proba"):
        blend_prob_all = (1.0 - text_weight) * best_model.predict_proba(X_test_all)[:, 1] + text_weight * char_prob_all
        blend_prob_phi = (1.0 - text_weight) * best_model.predict_proba(X_test_phi)[:, 1] + text_weight * char_prob_phi
        blend_pred_all = (blend_prob_all >= 0.5).astype(int)
        blend_pred_phi = (blend_prob_phi >= 0.5).astype(int)
        blend_metrics_all = {
            "accuracy": float(accuracy_score(test_y_all, blend_pred_all)),
            "precision": float(precision_score(test_y_all, blend_pred_all, zero_division=0)),
            "recall": float(recall_score(test_y_all, blend_pred_all, zero_division=0)),
            "f1": float(f1_score(test_y_all, blend_pred_all, zero_division=0)),
            "roc_auc": float(roc_auc_score(test_y_all, blend_prob_all)),
        }
        blend_metrics_phi = {
            "accuracy": float(accuracy_score(phi_test_y, blend_pred_phi)),
            "precision": float(precision_score(phi_test_y, blend_pred_phi, zero_division=0)),
            "recall": float(recall_score(phi_test_y, blend_pred_phi, zero_division=0)),
            "f1": float(f1_score(phi_test_y, blend_pred_phi, zero_division=0)),
            "roc_auc": float(roc_auc_score(phi_test_y, blend_prob_phi)),
        }
        blend_name = f"Hybrid ({best_name} + Char-NGram)"
        results[blend_name] = blend_metrics_all
        phi_results[blend_name] = blend_metrics_phi
        print(f"{blend_name} (multi-source): {blend_metrics_all}")
        print(f"{blend_name} (PhiUSIIL):     {blend_metrics_phi}")
        selected_label = blend_name
        best_predictions = blend_pred_all
    else:
        selected_label = best_name
        best_predictions = best_model.predict(X_test_all)

    MODEL_DIR.mkdir(exist_ok=True)
    REPORT_DIR.mkdir(exist_ok=True)
    if hasattr(best_model, "n_jobs"):
        # Avoid thread-pool overhead and sklearn parallel warnings during single-URL web inference.
        best_model.set_params(n_jobs=1)

    joblib.dump(
        {
            "model": best_model,
            "feature_columns": full_feature_columns,
            "text_vectorizer": text_vectorizer,
            "text_clf": text_clf,
            "text_weight": text_weight,
            "model_name": selected_label,
            "positive_label": "phishing",
            "negative_label": "legitimate",
            "openphish_urls": openphish_set,
            "threat_domains": threat_domains,
            "trusted_domains": trusted_domains,
            "top_brand_labels": top_brand_labels,
        },
        MODEL_DIR / "phishing_model.joblib",
        compress=3,
    )

    report = {
        "datasets": {
            "uci_phiusiil_rows": int(len(clean)),
            "openphish_urls": int(len(openphish_list)),
            "phishing_army_domains": int(len(phishing_army_list)),
            "tranco_trusted_domains_indexed": int(len(trusted_domains)),
            "augmented_legitimate_train_rows": int(len(phi_augmented_legitimate)),
        },
        "url_only_features": full_feature_columns,
        "feature_count": len(full_feature_columns),
        "positive_class": "phishing",
        "negative_class": "legitimate",
        "selected_model": selected_label,
        "model_comparison_multi_source": results,
        "model_comparison_phiusiil": phi_results,
        "classification_report": classification_report(
            test_y_all, best_predictions, target_names=["Legitimate", "Phishing"],
            output_dict=True, zero_division=0,
        ),
        "test_rows": int(len(test_y_all)),
        "warning": "Offline dataset evaluation is not a guarantee of real-world detection performance.",
    }
    (REPORT_DIR / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    fig, ax = plt.subplots(figsize=(6, 5))
    ConfusionMatrixDisplay.from_predictions(
        test_y_all, best_predictions, display_labels=["Legitimate", "Phishing"],
        cmap="Blues", ax=ax, colorbar=False,
    )
    ax.set_title(f"Confusion Matrix — {selected_label}")
    fig.tight_layout()
    fig.savefig(REPORT_DIR / "confusion_matrix.png", dpi=160)
    plt.close(fig)

    print("\nTraining complete.")
    print(f"Selected model: {selected_label}")
    print(f"Threat intel indexed: {len(threat_domains):,} phishing domains, {len(trusted_domains):,} trusted domains")
    print(f"Model saved: {MODEL_DIR / 'phishing_model.joblib'}")
    print(f"Metrics saved: {REPORT_DIR / 'metrics.json'}")


if __name__ == "__main__":
    main()
