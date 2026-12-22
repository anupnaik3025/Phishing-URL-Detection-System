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
    "support", "recover", "authenticate", "payment", "suspend", "unlock",
)
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
}
SUSPICIOUS_TLDS = {
    "top", "xyz", "site", "link", "cf", "ga", "ml", "gq", "tk",
    "icu", "cfd", "sbs", "buzz", "click", "loan", "work", "club",
    "online", "shop", "fun", "live", "pw", "vip", "page", "info", "ru",
}
OFFICIAL_BRAND_DOMAINS = {
    "paypal": ("paypal.com", "paypal.me"),
    "google": ("google.com", "google.co.in", "google.co.uk", "googleapis.com", "googleusercontent.com"),
    "microsoft": ("microsoft.com", "microsoftonline.com", "live.com", "outlook.com", "office.com", "office365.com", "azure.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "linkedin": ("linkedin.com",),
    "chase": ("chase.com",),
    "wellsfargo": ("wellsfargo.com",),
    "bankofamerica": ("bankofamerica.com",),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com",),
    "dropbox": ("dropbox.com",),
    "whatsapp": ("whatsapp.com",),
    "github": ("github.com", "github.io", "githubusercontent.com"),
}
LEET_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"})


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _normalise_url(value: str) -> str:
    value = str(value).strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        # Default bare user-entered domains to HTTPS so scheme omission is not penalized as HTTP.
        value = "https://" + value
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
        netloc = (parsed.netloc or "").lower()
        path = (parsed.path or "").rstrip("/")
        query = parsed.query or ""
        scheme = parsed.scheme.lower()
    except ValueError:
        host, netloc, path, query, scheme = "", "", "", "", "https"

    try:
        ipaddress.ip_address(host)
        has_ip = 1
    except ValueError:
        has_ip = 0

    host_no_www = re.sub(r"^www\.", "", host)
    host_parts = [part for part in host_no_www.split(".") if part]
    tld = host_parts[-1] if len(host_parts) >= 2 else ""
    registrable_domain = ".".join(host_parts[-2:]) if len(host_parts) >= 2 else host_no_www
    domain_without_tld = host_parts[-2] if len(host_parts) >= 2 else host_no_www

    try:
        port = parsed.port or 0
    except ValueError:
        port = 0

    canonical = (
        f"{scheme}://{host_no_www}"
        + (f":{port}" if port else "")
        + path
        + (f"?{query}" if query else "")
    )
    canonical_len = max(len(canonical), 1)
    host_len = max(len(host_no_www), 1)

    deleet_host = host_no_www.translate(LEET_MAP)
    brand_impersonation = 0
    for brand, official_domains in OFFICIAL_BRAND_DOMAINS.items():
        if brand in host_no_www or brand in deleet_host:
            is_official = any(
                host_no_www == domain or host_no_www.endswith("." + domain)
                for domain in official_domains
            )
            if not is_official:
                brand_impersonation = 1
                break

    digit_letter_mix = 1 if (
        not has_ip
        and any(re.search(r"[a-z]\d|\d[a-z]", label) for label in host_parts[:-1] if len(label) >= 4)
    ) else 0

    path_and_query = (path + (f"?{query}" if query else "")).lower()
    host_keywords = sum(word in host_no_www for word in SUSPICIOUS_WORDS)
    path_keywords = sum(word in path_and_query for word in SUSPICIOUS_WORDS)
    total_keywords = host_keywords + path_keywords

    host_digits = sum(ch.isdigit() for ch in host_no_www)
    host_hyphens = host_no_www.count("-")
    path_segments = [seg for seg in path.split("/") if seg]
    query_lower = query.lower()
    embedded_url = float(
        "http://" in query_lower
        or "https://" in query_lower
        or "http%3a" in query_lower
        or "https%3a" in query_lower
    )

    return {
        "url_length": float(len(canonical)),
        "host_length": float(len(host_no_www)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "host_dots": float(host_no_www.count(".")),
        "host_hyphens": float(host_hyphens),
        "path_segments": float(len(path_segments)),
        "host_digits": float(host_digits),
        "host_digit_ratio": host_digits / host_len,
        "path_digit_ratio": sum(ch.isdigit() for ch in path_and_query) / max(len(path_and_query), 1),
        "special_char_ratio": sum(not ch.isalnum() for ch in canonical) / canonical_len,
        "has_https": float(scheme == "https"),
        "has_ip_host": float(has_ip),
        "has_at_symbol": float("@" in netloc),
        "has_double_slash_in_path": float("//" in path),
        "has_percent_encoding": float("%" in canonical),
        "has_port": float(port > 0),
        "num_subdomains": float(max(len(host_parts) - 2, 0)),
        "domain_length": float(len(domain_without_tld)),
        "tld_length": float(len(tld)),
        "has_suspicious_tld": float(tld in SUSPICIOUS_TLDS),
        "host_digit_letter_mix": float(digit_letter_mix),
        "has_brand_impersonation": float(brand_impersonation),
        "host_suspicious_keywords": float(host_keywords),
        "path_suspicious_keywords": float(path_keywords),
        "suspicious_keyword_count": float(total_keywords),
        "uses_shortener": float(host_no_www in SHORTENERS),
        "url_entropy": float(_entropy(canonical)),
        "host_entropy": float(_entropy(host_no_www)),
        "num_query_parameters": float(query.count("&") + (1 if query else 0)),
        "has_embedded_url_in_query": embedded_url,
        "has_php_in_path": float(".php" in path.lower()),
        "http_with_keywords": float((scheme != "https") and (total_keywords > 0)),
    }


FEATURE_COLUMNS = list(extract_url_features("https://example.com").keys())


def transform_urls(urls):
    """Convert an iterable of URL strings into a DataFrame."""
    import pandas as pd
    return pd.DataFrame([extract_url_features(url) for url in urls], columns=FEATURE_COLUMNS)
