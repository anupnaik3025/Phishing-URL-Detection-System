"""Deep URL syntax, homograph, typosquatting, hacker-pattern, and threat-intel diagnostics."""
from __future__ import annotations
import ipaddress
import re
from dataclasses import dataclass, asdict

from feature_extractor import (
    CONFUSABLE_CHARS,
    FREE_HOSTING_SUFFIXES,
    INJECTION_PATTERNS,
    OFFICIAL_BRAND_DOMAINS,
    PAYLOAD_EXTENSIONS,
    SHORTENERS,
    SUSPICIOUS_TLDS,
    SUSPICIOUS_WORDS,
    ZERO_WIDTH_CHARS,
    extract_url_features,
    find_brand_impersonation,
    fold_visual_lookalikes,
    is_official_brand_host,
    safe_urlsplit,
    transform_urls,
)

DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file"}
VALID_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


@dataclass
class LinkFinding:
    severity: str  # critical | high | medium | low | info
    category: str
    message: str


def _damerau_levenshtein(a: str, b: str) -> int:
    """Compute Damerau-Levenshtein edit distance (supports adjacent transpositions)."""
    la, lb = len(a), len(b)
    if abs(la - lb) > 2:
        return 3
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + cost)
    return dp[la][lb]


def _check_typosquatting(host_no_www: str, trusted_domains: set[str], top_brand_labels: tuple[str, ...]) -> LinkFinding | None:
    """Detect brand impersonation or 1-edit / visual-homoglyph typosquatting."""
    if not host_no_www or host_no_www in trusted_domains:
        return None
    parts = [p for p in host_no_www.split(".") if p]
    if len(parts) < 2:
        return None

    reg_domain = ".".join(parts[-2:])
    if reg_domain in trusted_domains:
        return None

    dom_label = parts[-2]
    folded_label = fold_visual_lookalikes(dom_label)

    # Check visual lookalikes (arnazon -> amazon, paypa1 -> paypal) and 1-edit typosquats first.
    for brand, official_domains in OFFICIAL_BRAND_DOMAINS.items():
        if is_official_brand_host(host_no_www, official_domains):
            continue
        if folded_label == brand and dom_label != brand:
            return LinkFinding(
                severity="high",
                category="Fake / Lookalike Domain",
                message=f"Domain label '{dom_label}' visually mimics '{brand}' (homoglyph/leetspeak substitution).",
            )
        if len(brand) >= 5 and _damerau_levenshtein(folded_label, brand) == 1:
            return LinkFinding(
                severity="high",
                category="Typosquatting",
                message=f"Domain '{reg_domain}' is 1 character edit away from official brand '{brand}'.",
            )

    targeted_brand = find_brand_impersonation(host_no_www)
    if targeted_brand:
        return LinkFinding(
            severity="high",
            category="Brand Impersonation",
            message=f"Host '{host_no_www}' references or mimics official brand '{targeted_brand}' without owning its official domain.",
        )

    # Check against high-rank Tranco domain labels (length >= 6 to avoid coincidental short-word collisions).
    if len(dom_label) >= 6:
        for known_domain in top_brand_labels:
            known_label = known_domain.split(".")[0]
            if known_label == dom_label or len(known_label) < 6:
                continue
            if folded_label == known_label or _damerau_levenshtein(folded_label, known_label) == 1:
                return LinkFinding(
                    severity="high",
                    category="Typosquatting",
                    message=f"Domain '{reg_domain}' closely mimics top trusted domain '{known_domain}'.",
                )
    return None


def _check_syntax_and_errors(raw_url: str, info: dict) -> tuple[list[LinkFinding], bool]:
    """Identify malformed, broken, or dangerous-scheme URL errors."""
    findings: list[LinkFinding] = []
    fatal_syntax_error = False
    original = info["original"]
    scheme = info["scheme"]
    host = info["host"]
    host_no_www = info["host_no_www"]
    netloc = info["netloc"]

    if any(ch in original for ch in ZERO_WIDTH_CHARS):
        findings.append(LinkFinding("critical", "Hidden Characters", "URL contains invisible zero-width Unicode characters used to obfuscate links."))
        fatal_syntax_error = True

    if any(ch.isspace() or ord(ch) < 32 for ch in original):
        findings.append(LinkFinding("high", "Syntax Error", "URL contains spaces or control characters, which makes it malformed."))
        fatal_syntax_error = True

    if scheme in DANGEROUS_SCHEMES:
        findings.append(LinkFinding("critical", "Dangerous URI Scheme", f"'{scheme}:' is a non-HTTP executable/data URI scheme commonly used in XSS and hacker payloads."))
        fatal_syntax_error = True
        return findings, fatal_syntax_error

    if scheme not in ("http", "https"):
        findings.append(LinkFinding("high", "Unsupported Scheme", f"Scheme '{scheme}://' is not a standard web protocol (expected http:// or https://)."))
        fatal_syntax_error = True

    if "://" in original and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", original):
        findings.append(LinkFinding("high", "Malformed Scheme", "URL protocol prefix has invalid syntax (for example, 'htp://' or missing slashes)."))
        fatal_syntax_error = True

    if re.search(r"%(?![0-9a-fA-F]{2})", original):
        findings.append(LinkFinding("medium", "Encoding Error", "Contains malformed percent-encoding ('%' not followed by two hex digits)."))

    if info["port_error"]:
        findings.append(LinkFinding("high", "Invalid Port", "URL specifies a malformed or out-of-range port number (valid ports are 1–65535)."))
        fatal_syntax_error = True

    if info["parse_error"]:
        findings.append(LinkFinding("high", "Malformed Authority", "Could not parse the hostname/authority section cleanly."))
        fatal_syntax_error = True

    if not host and not fatal_syntax_error:
        findings.append(LinkFinding("high", "Missing Host", "URL does not contain a valid hostname or IP address."))
        fatal_syntax_error = True

    if host:
        is_ip = False
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            is_ip = False

        if not is_ip:
            # Detect broken dotted-quad IPs like 999.999.1.1
            if re.fullmatch(r"\d+(?:\.\d+){1,3}", host):
                findings.append(LinkFinding("high", "Invalid IP Address", f"'{host}' looks like an IPv4 address but has invalid octet values."))
                fatal_syntax_error = True
            elif ".." in host or host.startswith(".") or host.endswith("."):
                findings.append(LinkFinding("high", "Malformed Hostname", f"Hostname '{host}' contains empty labels or trailing/consecutive dots."))
                fatal_syntax_error = True
            else:
                labels = host.split(".")
                if len(labels) == 1 and host != "localhost":
                    findings.append(LinkFinding("medium", "Missing TLD", f"Host '{host}' has no top-level domain (like .com or .org)."))
                    fatal_syntax_error = True
                elif any(ord(ch) > 127 for ch in host):
                    ascii_folded = host.translate(CONFUSABLE_CHARS)
                    findings.append(LinkFinding("critical", "Homograph Spoofing", f"Host contains non-ASCII/confusable Unicode characters (looks like '{ascii_folded}')."))
                else:
                    for lbl in labels:
                        if not VALID_HOST_LABEL_RE.match(lbl):
                            findings.append(LinkFinding("high", "Invalid Domain Label", f"Domain label '{lbl}' violates DNS hostname syntax."))
                            fatal_syntax_error = True
                            break
                    if not fatal_syntax_error and len(labels[-1]) < 2:
                        findings.append(LinkFinding("high", "Invalid TLD", f"Top-level domain '.{labels[-1]}' is too short to be valid."))
                        fatal_syntax_error = True

    if info["scheme_omitted"] and not fatal_syntax_error:
        findings.append(LinkFinding("info", "Normalized Scheme", f"No scheme provided; normalized '{host_no_www or host}' as HTTPS for inspection."))

    if "@" in netloc:
        findings.append(LinkFinding("critical", "Authority @ Trick", "Contains '@' inside the authority section; browsers ignore text before '@' and connect to the trailing host."))

    return findings, fatal_syntax_error


def _collect_threat_signals(
    info: dict,
    features: dict[str, float],
    bundle: dict | None,
) -> tuple[list[LinkFinding], bool, bool]:
    """Collect heuristic + threat-intelligence findings beyond syntax checks."""
    findings: list[LinkFinding] = []
    original = info["original"]
    host = info["host"]
    host_no_www = info["host_no_www"]
    path = info["path"]
    query = info["query"]
    scheme = info["scheme"]

    trusted_domains: set[str] = (bundle or {}).get("trusted_domains", set())
    threat_domains: set[str] = (bundle or {}).get("threat_domains", set())
    openphish_urls: set[str] = (bundle or {}).get("openphish_urls", set())
    top_brand_labels: tuple[str, ...] = (bundle or {}).get("top_brand_labels", ())

    host_parts = [p for p in host_no_www.split(".") if p]
    reg_domain = ".".join(host_parts[-2:]) if len(host_parts) >= 2 else host_no_www
    tld = host_parts[-1] if len(host_parts) >= 2 else ""

    # 1. Exact threat-intelligence feed match
    threat_feed_hit = False
    canonical_check = f"{scheme}://{host_no_www}{path}" + (f"?{query}" if query else "")
    if original.rstrip("/") in openphish_urls or canonical_check.rstrip("/") in openphish_urls:
        threat_feed_hit = True
        findings.append(LinkFinding("critical", "Active Phishing Feed", "Exact URL matched the OpenPhish active phishing intelligence feed."))
    elif host_no_www in threat_domains or reg_domain in threat_domains:
        threat_feed_hit = True
        findings.append(LinkFinding("critical", "Blocklisted Phishing Domain", f"Domain '{reg_domain}' appears in the PhishingArmy / OpenPhish phishing intelligence feed."))

    trusted_hit = (host_no_www in trusted_domains or reg_domain in trusted_domains) and not threat_feed_hit
    is_official_brand = any(is_official_brand_host(host_no_www, doms) for doms in OFFICIAL_BRAND_DOMAINS.values())

    # 2. Typosquatting & brand impersonation
    typo_finding = _check_typosquatting(host_no_www, trusted_domains, top_brand_labels)
    if typo_finding:
        findings.append(typo_finding)

    # 3. Punycode IDN spoofing
    if features["has_punycode"]:
        findings.append(LinkFinding("high", "Punycode Domain", "Hostname uses Punycode ('xn--'), a common technique for internationalized homograph spoofing."))

    # 4. Hacker / exploit / payload indicators
    if features["has_injection_pattern"]:
        findings.append(LinkFinding("critical", "Exploit / Injection Pattern", "URL contains web-exploit or injection signatures (e.g., XSS, SQL injection, path traversal, or null byte)."))

    if features["has_payload_extension"]:
        findings.append(LinkFinding("high", "Executable Payload", "URL points directly to an executable or script payload extension (.exe, .apk, .ps1, .bat, etc.)."))

    if features["has_ip_host"]:
        findings.append(LinkFinding("high", "Raw IP Host", f"Uses raw IP address '{host}' instead of a registered domain name."))

    if info["port"] and info["port"] not in (80, 443):
        findings.append(LinkFinding("medium", "Non-Standard Port", f"Connects over unusual port :{info['port']} instead of standard HTTP/HTTPS ports."))

    if features["has_double_slash_in_path"]:
        findings.append(LinkFinding("medium", "Path Redirect Trick", "Contains '//' inside the URL path, sometimes used to disguise open redirects."))

    if features["has_embedded_url_in_query"]:
        findings.append(LinkFinding("medium", "Embedded Redirect URL", "Query parameters contain another nested HTTP/HTTPS URL (potential open redirect)."))

    if features["uses_shortener"]:
        findings.append(LinkFinding("medium", "URL Shortener", f"Uses URL shortener '{host_no_www}', which conceals the final destination."))

    if features["has_suspicious_tld"] and not trusted_hit:
        findings.append(LinkFinding("medium", "High-Abuse TLD", f"Uses '.{tld}', a top-level domain frequently abused in phishing campaigns."))

    if scheme == "http" and not info["scheme_omitted"]:
        sev = "high" if features["suspicious_keyword_count"] > 0 else "medium"
        findings.append(LinkFinding(sev, "Unencrypted HTTP", "Uses unencrypted HTTP instead of HTTPS; credentials or data sent here are not encrypted."))

    matched_words = [w for w in SUSPICIOUS_WORDS if w in (host_no_www + path + "?" + query).lower()]
    if matched_words and not is_official_brand and (features["host_suspicious_keywords"] > 0 or len(matched_words) >= 2 or scheme != "https"):
        findings.append(LinkFinding("medium", "Phishing Keywords", f"Contains sensitive/urgency terms commonly targeted in phishing: {', '.join(matched_words[:5])}."))

    if features["host_digit_letter_mix"] and not trusted_hit:
        findings.append(LinkFinding("medium", "Mixed Digits in Domain", "Domain mixes letters and digits inside the same label, which can indicate obfuscation or typosquatting."))

    if features["has_percent_encoding"] and original.count("%") >= 2:
        findings.append(LinkFinding("medium", "Encoded Obfuscation", "Uses multiple percent-encoded characters that may obscure the real destination path."))

    if features["has_free_hosting"] and (features["suspicious_keyword_count"] > 0 or features["has_brand_impersonation"]):
        findings.append(LinkFinding("medium", "Abused Cloud / Free Host", "Combines free hosting/serverless domain with sensitive phishing or brand terms."))

    if trusted_hit and not any(f.severity in ("critical", "high") for f in findings):
        findings.append(LinkFinding("info", "Trusted Domain Rank", f"Domain '{reg_domain}' appears in the Tranco top legitimate websites index."))

    return findings, threat_feed_hit, trusted_hit


def analyze_url(raw_url: str, bundle: dict | None) -> dict:
    """Run complete syntax diagnostics, threat intel, and ML classification on a URL."""
    info = safe_urlsplit(raw_url)
    syntax_findings, fatal_syntax_error = _check_syntax_and_errors(raw_url, info)

    host_no_www = info["host_no_www"]
    host_parts = [p for p in host_no_www.split(".") if p]
    reg_domain = ".".join(host_parts[-2:]) if len(host_parts) >= 2 else host_no_www
    subdomains = ".".join(host_parts[:-2]) if len(host_parts) > 2 else "None"

    parsed_summary = {
        "scheme": info["scheme"].upper() if info["scheme"] else "Unknown",
        "host": info["host"] or "Invalid / Missing",
        "registrable_domain": reg_domain or "Invalid / Missing",
        "subdomains": subdomains,
        "path": info["path"] or "/",
        "query": info["query"] or "None",
    }

    if fatal_syntax_error:
        has_critical = any(f.severity == "critical" for f in syntax_findings)
        return {
            "label": "Dangerous / Malformed Link" if has_critical else "Malformed / Invalid Link",
            "risk_level": "critical" if has_critical else "invalid",
            "risk_score": 99 if has_critical else 85,
            "is_phishing": True,
            "is_valid": False,
            "confidence": None,
            "findings": [asdict(f) for f in syntax_findings],
            "parsed": parsed_summary,
        }

    if bundle is None:
        raise RuntimeError("Model is not trained. Run python train_model.py first.")

    features = extract_url_features(info["original"])
    feature_df = transform_urls([info["original"]])
    model = bundle["model"]
    ml_pred = int(model.predict(feature_df)[0])
    phish_prob = float(model.predict_proba(feature_df)[0][1]) if hasattr(model, "predict_proba") else float(ml_pred)

    threat_findings, threat_feed_hit, _ = _collect_threat_signals(info, features, bundle)
    all_findings = syntax_findings + threat_findings

    has_critical = any(f.severity == "critical" for f in all_findings)
    has_high = any(f.severity == "high" for f in all_findings)

    # Combine ML probability with deterministic security rules so critical findings are never masked.
    risk_score = round(phish_prob * 100)
    if threat_feed_hit or has_critical:
        risk_score = max(risk_score, 95)
    elif has_high:
        risk_score = max(risk_score, 78)

    if threat_feed_hit or has_critical or risk_score >= 60:
        label = "Potentially Phishing"
        risk_level = "danger"
        is_phishing = True
    elif has_high or risk_score >= 42 or sum(f.severity == "medium" for f in all_findings) >= 2:
        label = "Suspicious / Caution"
        risk_level = "caution"
        is_phishing = True
    else:
        label = "Likely Legitimate"
        risk_level = "safe"
        is_phishing = False

    if not any(f.severity != "info" for f in all_findings):
        all_findings.append(
            LinkFinding(
                "info",
                "Clean Structural Check",
                "No syntax errors, homograph spoofing, typosquatting, hacker payloads, or phishing blocklist matches detected.",
            )
        )

    confidence = phish_prob * 100 if is_phishing else (1.0 - phish_prob) * 100
    if (threat_feed_hit or has_critical) and confidence < 95.0:
        confidence = float(risk_score)

    return {
        "label": label,
        "risk_level": risk_level,
        "risk_score": int(risk_score),
        "is_phishing": is_phishing,
        "is_valid": True,
        "confidence": round(confidence, 1),
        "findings": [asdict(f) for f in all_findings],
        "parsed": parsed_summary,
    }
