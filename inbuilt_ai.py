"""Self-contained inbuilt AI fallback engine so PhishGuard runs with zero setup."""
from __future__ import annotations
import gzip
import json
from pathlib import Path
from sklearn.ensemble import HistGradientBoostingClassifier

from feature_extractor import (
    FEATURE_COLUMNS,
    OFFICIAL_BRAND_DOMAINS,
    is_official_brand_host,
    safe_urlsplit,
    transform_urls,
)

ROOT = Path(__file__).resolve().parent
INBUILT_CORPUS_PATH = ROOT / "data" / "inbuilt_corpus.json.gz"

# Minimal emergency seed used only if both phishing_model.joblib and inbuilt_corpus.json.gz are absent.
EMERGENCY_LEGIT_URLS = [
    "https://www.google.com",
    "https://www.google.com/search?q=python",
    "https://github.com",
    "https://github.com/anupnaik3025/Phishing-URL-Detection-System",
    "https://www.linkedin.com/in/anup-naik",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://docs.python.org/3/library/urllib.parse.html",
    "https://stackoverflow.com/questions/12345/how-to-parse-url",
    "https://www.amazon.com/dp/B08N5WRWNW",
    "https://www.microsoft.com/en-us",
    "https://www.apple.com",
]
EMERGENCY_PHISH_URLS = [
    "http://192.168.1.1/login",
    "http://paypa1-secure-login.com/update",
    "https://www.paypal-account-verify.com",
    "https://www.micros0ft-support.com",
    "https://www.g00gle-portal.xyz",
    "https://bit.ly/3xYzVerify",
    "https://www.google.com@evil-site.com/login",
    "https://login.microsoft.com.verify-user.com/auth",
    "http://login-bank.com:8080/signin",
    "http://example.com/%6c%6f%67%69%6e",
    "https://secure-login-chase-account.xyz/update",
    "http://free-bonus-claim-wallet.top/signin",
]


def _load_corpus() -> tuple[list[str], list[str], set[str], tuple[str, ...]]:
    if INBUILT_CORPUS_PATH.exists():
        raw = gzip.decompress(INBUILT_CORPUS_PATH.read_bytes()).decode("utf-8")
        data = json.loads(raw)
        return (
            data.get("legitimate_urls", EMERGENCY_LEGIT_URLS),
            data.get("phishing_urls", EMERGENCY_PHISH_URLS),
            set(data.get("trusted_domains", ())),
            tuple(data.get("top_brand_labels", ())),
        )
    return EMERGENCY_LEGIT_URLS, EMERGENCY_PHISH_URLS, {"google.com", "github.com", "amazon.com"}, ()


def build_inbuilt_bundle() -> dict:
    """Train a fast, self-contained Hist Gradient Boosting bundle directly in memory."""
    leg_urls, phish_urls, trusted_domains, top_brand_labels = _load_corpus()
    urls = leg_urls + phish_urls
    labels = [0] * len(leg_urls) + [1] * len(phish_urls)

    features = transform_urls(urls)
    model = HistGradientBoostingClassifier(
        max_iter=150,
        learning_rate=0.08,
        max_leaf_nodes=31,
        random_state=42,
    )
    model.fit(features, labels)

    threat_domains = set()
    for url in phish_urls:
        host = safe_urlsplit(url)["host_no_www"]
        if not host or "." not in host or host.replace(".", "").isdigit():
            continue
        parts = host.split(".")
        reg_dom = ".".join(parts[-2:]) if len(parts) >= 2 else host
        if host in trusted_domains or reg_dom in trusted_domains:
            continue
        if any(is_official_brand_host(host, doms) for doms in OFFICIAL_BRAND_DOMAINS.values()):
            continue
        threat_domains.add(host)

    return {
        "model": model,
        "feature_columns": FEATURE_COLUMNS,
        "model_name": "Hist Gradient Boosting (Inbuilt)",
        "positive_label": "phishing",
        "negative_label": "legitimate",
        "openphish_urls": set(),
        "threat_domains": threat_domains,
        "trusted_domains": trusted_domains,
        "top_brand_labels": top_brand_labels,
        "source": "inbuilt",
    }
