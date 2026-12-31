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
    "surf", "cyou", "rest", "cam", "monster",
}
TRUSTED_TLDS = {
    "edu", "gov", "mil",
}
TRUSTED_MULTI_TLDS = (".ac.uk", ".gov.uk", ".edu.au", ".gov.au", ".gc.ca", ".gob.mx")
PAYLOAD_EXTENSIONS = (
    ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".msi",
    ".apk", ".dll", ".sh", ".jar", ".hta", ".iso", ".dmg", ".lnk",
)
INJECTION_PATTERNS = (
    "<script", "javascript:", "onerror=", "onload=", "eval(",
    "document.cookie", "union select", "' or 1=1", "../", "..\\", "%00",
)
FREE_HOSTING_SUFFIXES = (
    ".workers.dev", ".pages.dev", ".s3-website", ".firebaseapp.com",
    ".web.app", ".duckdns.org", ".ngrok.io", ".ngrok-free.app",
    ".trycloudflare.com", ".weebly.com", ".weeblysite.com",
    ".000webhostapp.com", ".wixsite.com", ".myportfolio.com",
    ".blogspot.com", ".godaddysites.com", ".canva.site",
    ".carrd.co", ".start.page", ".herokuapp.com",
)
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
    "adobe": ("adobe.com",),
    "yahoo": ("yahoo.com",),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "roblox": ("roblox.com",),
    "openai": ("openai.com", "chatgpt.com"),
}
LEET_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"})
CONFUSABLE_CHARS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "і": "i", "у": "y", "к": "k",
    "А": "a", "Е": "e", "О": "o", "Р": "p", "С": "c", "Х": "x", "І": "i",
    "α": "a", "ο": "o", "ε": "e", "ρ": "p", "ι": "i", "ν": "v",
})
ZERO_WIDTH_CHARS = ("\u200b", "\u200c", "\u200d", "\ufeff", "\u2060")


def _max_consonant_run(text: str) -> int:
    """Return longest consecutive ASCII consonant streak (high in random/DGA slugs)."""
    best = 0
    run = 0
    vowels = set("aeiou")
    for ch in text.lower():
        if "a" <= ch <= "z" and ch not in vowels:
            run += 1
            if run > best:
                best = run
        else:
            run = 0
    return best


def canonical_url_text(raw_url: str) -> str:
    """Return canonical lowercase host+path+query text for character n-gram modeling."""
    info = safe_urlsplit(raw_url)
    return (info["host_no_www"] + info["path"] + ("?" + info["query"] if info["query"] else "")).lower()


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


def fold_visual_lookalikes(text: str) -> str:
    """Fold leetspeak, Cyrillic/Greek confusables, and multi-character lookalikes."""
    folded = text.lower().translate(CONFUSABLE_CHARS).translate(LEET_MAP)
    return folded.replace("rn", "m").replace("vv", "w").replace("cl", "d")


def is_official_brand_host(host_no_www: str, official_domains: tuple[str, ...]) -> bool:
    return any(
        host_no_www == domain or host_no_www.endswith("." + domain)
        for domain in official_domains
    )


BOUNDARY_BRANDS = {"apple", "chase", "steam", "adobe"}


def find_brand_impersonation(host_no_www: str) -> str | None:
    """Return the targeted brand name if host mimics an official brand without owning its domain."""
    if not host_no_www:
        return None
    folded = fold_visual_lookalikes(host_no_www)
    for brand, official_domains in OFFICIAL_BRAND_DOMAINS.items():
        if brand in BOUNDARY_BRANDS:
            pattern = rf"(?<![a-z]){re.escape(brand)}(?:id)?(?![a-z])"
            matched = bool(re.search(pattern, host_no_www) or re.search(pattern, folded))
        else:
            matched = brand in host_no_www or brand in folded
        if matched and not is_official_brand_host(host_no_www, official_domains):
            return brand
    return None


def safe_urlsplit(raw_url: str) -> dict:
    """Parse URL safely without throwing on malformed ports or IPv6 literals."""
    original = str(raw_url).strip()
    has_scheme_prefix = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", original))
    if has_scheme_prefix and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", original):
        scheme_only = original.split(":", 1)[0].lower()
        return {
            "original": original,
            "normalized": original,
            "scheme": scheme_only,
            "host": "",
            "host_no_www": "",
            "netloc": "",
            "path": original.split(":", 1)[1],
            "query": "",
            "port": None,
            "port_error": False,
            "parse_error": False,
            "scheme_omitted": False,
        }

    scheme_omitted = not bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", original))
    normalized = _normalise_url(original)
    parse_error = False
    port = None
    port_error = False
    try:
        parsed = urlsplit(normalized)
        scheme = parsed.scheme.lower()
        netloc = (parsed.netloc or "").lower()
        try:
            host = (parsed.hostname or "").lower()
        except ValueError:
            host = ""
            parse_error = True
        path = (parsed.path or "").rstrip("/")
        query = parsed.query or ""
        try:
            port = parsed.port
        except ValueError:
            port_error = True
            host_only = netloc.rsplit("@", 1)[-1]
            if ":" in host_only and not host_only.startswith("["):
                host = host_only.split(":", 1)[0].lower()
    except ValueError:
        scheme, netloc, host, path, query = "https", "", "", "", ""
        parse_error = True

    host_no_www = re.sub(r"^www\.", "", host)
    return {
        "original": original,
        "normalized": normalized,
        "scheme": scheme,
        "host": host,
        "host_no_www": host_no_www,
        "netloc": netloc,
        "path": path,
        "query": query,
        "port": port,
        "port_error": port_error,
        "parse_error": parse_error,
        "scheme_omitted": scheme_omitted,
    }


def extract_url_features(raw_url: str) -> dict[str, float]:
    """Return a stable set of numeric URL-text features.

    No DNS lookup, HTTP request, redirect following, or HTML inspection occurs.
    """
    info = safe_urlsplit(raw_url)
    original = info["original"]
    scheme = info["scheme"]
    host = info["host"]
    host_no_www = info["host_no_www"]
    netloc = info["netloc"]
    path = info["path"]
    query = info["query"]
    port = info["port"] or 0

    try:
        ipaddress.ip_address(host)
        has_ip = 1
    except ValueError:
        has_ip = 0

    host_parts = [part for part in host_no_www.split(".") if part]
    tld = host_parts[-1] if len(host_parts) >= 2 else ""
    domain_without_tld = host_parts[-2] if len(host_parts) >= 2 else host_no_www

    canonical = (
        f"{scheme}://{host_no_www}"
        + (f":{port}" if port else "")
        + path
        + (f"?{query}" if query else "")
    )
    canonical_len = max(len(canonical), 1)
    host_len = max(len(host_no_www), 1)

    brand_impersonation = 1 if find_brand_impersonation(host_no_www) else 0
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
    full_lower = original.lower()

    embedded_url = float(
        "http://" in query_lower
        or "https://" in query_lower
        or "http%3a" in query_lower
        or "https%3a" in query_lower
    )
    has_non_ascii_host = float(any(ord(ch) > 127 for ch in host))
    has_punycode = float("xn--" in host)
    has_payload_ext = float(any(path.lower().endswith(ext) or (ext + "?") in full_lower for ext in PAYLOAD_EXTENSIONS))
    has_injection = float(any(pat in full_lower for pat in INJECTION_PATTERNS))
    has_free_host = float(any(host_no_www.endswith(suffix) or suffix in host_no_www for suffix in FREE_HOSTING_SUFFIXES))
    has_trusted_tld = float(
        tld in TRUSTED_TLDS or any(host_no_www.endswith(suffix) for suffix in TRUSTED_MULTI_TLDS)
    )
    host_alpha = [ch for ch in domain_without_tld.lower() if ch.isalpha()]
    host_vowels = sum(ch in "aeiou" for ch in host_alpha)
    host_vowel_ratio = (host_vowels / len(host_alpha)) if host_alpha else 0.0
    max_cons_host = float(_max_consonant_run(domain_without_tld))
    max_cons_path = float(_max_consonant_run(path))
    has_fragment = float("#" in original)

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
        "has_port": float(port > 0 or info["port_error"]),
        "num_subdomains": float(max(len(host_parts) - 2, 0)),
        "domain_length": float(len(domain_without_tld)),
        "tld_length": float(len(tld)),
        "has_suspicious_tld": float(tld in SUSPICIOUS_TLDS),
        "has_trusted_tld": has_trusted_tld,
        "host_digit_letter_mix": float(digit_letter_mix),
        "has_brand_impersonation": float(brand_impersonation),
        "host_suspicious_keywords": float(host_keywords),
        "path_suspicious_keywords": float(path_keywords),
        "suspicious_keyword_count": float(total_keywords),
        "uses_shortener": float(host_no_www in SHORTENERS),
        "url_entropy": float(_entropy(canonical)),
        "host_entropy": float(_entropy(host_no_www)),
        "host_vowel_ratio": float(host_vowel_ratio),
        "max_consonant_run_host": max_cons_host,
        "max_consonant_run_path": max_cons_path,
        "num_query_parameters": float(query.count("&") + (1 if query else 0)),
        "has_embedded_url_in_query": embedded_url,
        "has_php_in_path": float(".php" in path.lower()),
        "http_with_keywords": float((scheme != "https") and (total_keywords > 0)),
        "has_punycode": has_punycode,
        "has_non_ascii_host": has_non_ascii_host,
        "has_payload_extension": has_payload_ext,
        "has_injection_pattern": has_injection,
        "has_free_hosting": has_free_host,
        "has_fragment": has_fragment,
    }


FEATURE_COLUMNS = list(extract_url_features("https://example.com").keys())


def transform_urls(urls):
    """Convert an iterable of URL strings into a DataFrame."""
    import pandas as pd
    return pd.DataFrame([extract_url_features(url) for url in urls], columns=FEATURE_COLUMNS)
