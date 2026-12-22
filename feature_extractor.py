"""Extract deterministic features from a URL string only."""
from __future__ import annotations
import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlsplit

SUSPICIOUS_WORDS = (
    "login", "verify", "update", "secure", "account", "banking",
    "confirm", "password", "signin", "wallet", "bonus", "free",
    "support", "recover", "authenticate", "payment",
)
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
}

def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())

def _normalise_url(value: str) -> str:
    value = str(value).strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "http://" + value
    return value

def extract_url_features(raw_url: str) -> dict[str, float]:
    """Return a stable set of numeric URL-text features.

    No DNS lookup, HTTP request, redirect following, or HTML inspection occurs.
    """
    original = str(raw_url).strip()
    normalized = _normalise_url(original)
    try:
        parsed = urlsplit(normalized)
        host = (parsed.hostname or "").lower()
        path = parsed.path or ""
        query = parsed.query or ""
    except ValueError:
        host, path, query = "", "", ""

    try:
        ipaddress.ip_address(host)
        has_ip = 1
    except ValueError:
        has_ip = 0

    full = original.lower()
    host_parts = [p for p in host.split(".") if p]
    tokens = sum(word in full for word in SUSPICIOUS_WORDS)
    special_chars = sum(not c.isalnum() for c in original)
    digit_count = sum(c.isdigit() for c in original)
    alpha_count = sum(c.isalpha() for c in original)
    at_count = original.count("@")
    hyphen_count = original.count("-")
    dot_count = original.count(".")
    slash_count = original.count("/")
    percent_count = original.count("%")
    underscore_count = original.count("_")
    equal_count = original.count("=")
    amp_count = original.count("&")
    question_count = original.count("?")
    colon_count = original.count(":")
    length = max(len(original), 1)
    tld = host_parts[-1] if len(host_parts) >= 2 else ""
    domain_without_tld = host_parts[-2] if len(host_parts) >= 2 else host
    try:
        port = parsed.port or 0
    except ValueError:
        port = 0

    return {
        "url_length": float(len(original)),
        "host_length": float(len(host)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "num_dots": float(dot_count),
        "num_hyphens": float(hyphen_count),
        "num_slashes": float(slash_count),
        "num_digits": float(digit_count),
        "num_letters": float(alpha_count),
        "num_special_chars": float(special_chars),
        "digit_ratio": digit_count / length,
        "special_char_ratio": special_chars / length,
        "dot_ratio": dot_count / length,
        "hyphen_ratio": hyphen_count / length,
        "has_https": float(parsed.scheme.lower() == "https"),
        "has_ip_host": float(has_ip),
        "has_at_symbol": float(at_count > 0),
        "has_double_slash_in_path": float("//" in path),
        "has_percent_encoding": float(percent_count > 0),
        "has_port": float(port > 0),
        "num_subdomains": float(max(len(host_parts) - 2, 0)),
        "domain_length": float(len(domain_without_tld)),
        "tld_length": float(len(tld)),
        "num_query_parameters": float(query.count("&") + (1 if query else 0)),
        "num_equals": float(equal_count),
        "num_ampersands": float(amp_count),
        "num_underscores": float(underscore_count),
        "num_colons": float(colon_count),
        "suspicious_keyword_count": float(tokens),
        "uses_shortener": float(host in SHORTENERS),
        "url_entropy": float(_entropy(original)),
        "host_entropy": float(_entropy(host)),
        "has_https_text": float("https" in full),
        "has_login_word": float("login" in full or "signin" in full),
        "has_account_word": float("account" in full),
        "has_verify_word": float("verify" in full or "confirm" in full),
    }

FEATURE_COLUMNS = list(extract_url_features("https://example.com").keys())

def transform_urls(urls):
    """Convert an iterable of URL strings into a DataFrame."""
    import pandas as pd
    return pd.DataFrame([extract_url_features(url) for url in urls], columns=FEATURE_COLUMNS)
