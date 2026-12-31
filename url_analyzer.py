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
    canonical_url_text,
    extract_url_features,
    find_brand_impersonation,
    fold_visual_lookalikes,
    is_official_brand_host,
    safe_urlsplit,
    transform_urls,
)
from live_inspector import run_live_checks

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
                category="Fake Brand Lookalike",
                message=f"The name '{dom_label}' looks almost identical to the real brand '{brand}' (by swapping lookalike letters such as 'rn' for 'm' or '1' for 'l').",
            )
        if len(brand) >= 5 and _damerau_levenshtein(folded_label, brand) == 1:
            return LinkFinding(
                severity="high",
                category="Misspelled Brand Name (Typosquatting)",
                message=f"'{reg_domain}' is spelled 1 letter off from the real brand '{brand}' — a common scam trick to fool visitors.",
            )

    targeted_brand = find_brand_impersonation(host_no_www)
    if targeted_brand:
        return LinkFinding(
            severity="high",
            category="Fake Brand Usage",
            message=f"The website '{host_no_www}' uses the well-known name '{targeted_brand}' inside a domain not owned by {targeted_brand}.",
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
                    category="Misspelled Website Name (Typosquatting)",
                    message=f"'{reg_domain}' looks almost identical to the trusted website '{known_domain}'.",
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
        findings.append(LinkFinding("critical", "Hidden Invisible Characters", "This link contains invisible characters designed to hide its true destination."))
        fatal_syntax_error = True

    if any(ch.isspace() or ord(ch) < 32 for ch in original):
        findings.append(LinkFinding("high", "Spaces or Broken Text", "Website links cannot contain spaces or line breaks, so this link is broken."))
        fatal_syntax_error = True

    if scheme in DANGEROUS_SCHEMES:
        findings.append(LinkFinding("critical", "Dangerous Hacker Link Type", f"'{scheme}:' is not a normal website link — hackers use it to run hidden code or steal browser data."))
        fatal_syntax_error = True
        return findings, fatal_syntax_error

    if scheme not in ("http", "https"):
        findings.append(LinkFinding("high", "Wrong Website Prefix", f"Links should start with 'https://' or 'http://', not '{scheme}://'."))
        fatal_syntax_error = True

    if "://" in original and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", original):
        findings.append(LinkFinding("high", "Broken Prefix Format", "The start of the link has a typo (like 'htp://' or missing '//')."))
        fatal_syntax_error = True

    if re.search(r"%(?![0-9a-fA-F]{2})", original):
        findings.append(LinkFinding("medium", "Broken Web Characters", "Contains incomplete '%' characters, which usually means the link was cut off or copied wrongly."))

    if info["port_error"]:
        findings.append(LinkFinding("high", "Wrong Port Number", "The port number after ':' is invalid. Valid port numbers must be between 1 and 65535."))
        fatal_syntax_error = True

    if info["parse_error"]:
        findings.append(LinkFinding("high", "Broken Website Address", "The website address format could not be read properly because of invalid characters."))
        fatal_syntax_error = True

    if not host and not fatal_syntax_error:
        findings.append(LinkFinding("high", "Missing Website Name", "No website name or server number was found in this link."))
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
                findings.append(LinkFinding("high", "Wrong IP Number", f"'{host}' looks like a numeric server address, but the numbers are invalid (each must be 0–255)."))
                fatal_syntax_error = True
            elif ".." in host or host.startswith(".") or host.endswith("."):
                findings.append(LinkFinding("high", "Extra Dots in Website Name", f"'{host}' has extra or misplaced dots ('..'), so this link will not work."))
                fatal_syntax_error = True
            else:
                labels = host.split(".")
                if len(labels) == 1 and host != "localhost":
                    findings.append(LinkFinding("medium", "Incomplete Website Name", f"'{host}' is missing an ending like '.com', '.org', or '.in'."))
                    fatal_syntax_error = True
                elif any(ord(ch) > 127 for ch in host):
                    ascii_folded = host.translate(CONFUSABLE_CHARS)
                    findings.append(LinkFinding("critical", "Fake Lookalike Letters", f"This address uses foreign lookalike letters disguised to look like '{ascii_folded}'."))
                else:
                    for lbl in labels:
                        if not VALID_HOST_LABEL_RE.match(lbl):
                            findings.append(LinkFinding("high", "Invalid Characters in Name", f"'{lbl}' contains symbols or hyphens in places not allowed in real website names."))
                            fatal_syntax_error = True
                            break
                    if not fatal_syntax_error and len(labels[-1]) < 2:
                        findings.append(LinkFinding("high", "Broken Website Ending", f"The ending '.{labels[-1]}' is too short to be a real website address."))
                        fatal_syntax_error = True

    if info["scheme_omitted"] and not fatal_syntax_error:
        findings.append(LinkFinding("info", "Added HTTPS Automatically", f"You didn't include 'https://', so we checked '{host_no_www or host}' as a standard secure link."))

    if "@" in netloc:
        findings.append(LinkFinding("critical", "Hidden Redirect Trick ('@')", "Contains '@' inside the website name. Browsers ignore everything before '@' and actually open the site after it."))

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
        findings.append(LinkFinding("critical", "Known Active Scam Link", "This exact link was reported in the OpenPhish live scam database."))
    elif host_no_www in threat_domains or reg_domain in threat_domains:
        threat_feed_hit = True
        findings.append(LinkFinding("critical", "Known Scam Website (Blocklisted)", f"The website '{reg_domain}' is listed in public cyber-security scam blocklists (PhishingArmy / OpenPhish)."))

    trusted_hit = (host_no_www in trusted_domains or reg_domain in trusted_domains) and not threat_feed_hit
    is_official_brand = any(is_official_brand_host(host_no_www, doms) for doms in OFFICIAL_BRAND_DOMAINS.values())

    # 2. Typosquatting & brand impersonation
    typo_finding = _check_typosquatting(host_no_www, trusted_domains, top_brand_labels)
    if typo_finding:
        findings.append(typo_finding)

    # 3. Punycode IDN spoofing
    if features["has_punycode"]:
        findings.append(LinkFinding("high", "Hidden Foreign Letters (Punycode)", "Starts with 'xn--', a trick used to disguise foreign lookalike characters as normal website letters."))

    # 4. Hacker / exploit / payload indicators
    if features["has_injection_pattern"]:
        findings.append(LinkFinding("critical", "Hacker Attack Code Detected", "Contains code snippets (like '<script>' or database commands) used to attack websites or steal data."))

    if features["has_payload_extension"]:
        findings.append(LinkFinding("high", "Downloadable Program / Malware Risk", "Links directly to an installable program or script file (.exe, .apk, .ps1, etc.) that could harm your device."))

    if features["has_ip_host"]:
        findings.append(LinkFinding("high", "Number-Only Server Address", f"Uses raw numbers ('{host}') instead of a real company website name, which scammers often use to hide."))

    if info["port"] and info["port"] not in (80, 443):
        findings.append(LinkFinding("medium", "Unusual Connection Port", f"Connects through unusual port :{info['port']} instead of normal web ports."))

    if features["has_double_slash_in_path"]:
        findings.append(LinkFinding("medium", "Suspicious Redirect Pattern", "Contains '//' inside the page path, sometimes used to secretly forward you elsewhere."))

    if features["has_embedded_url_in_query"]:
        findings.append(LinkFinding("medium", "Hidden Link Inside Link", "Contains a second website address tucked inside the link, which can redirect you to an unsafe page."))

    if features["uses_shortener"]:
        findings.append(LinkFinding("medium", "Shortened Link (Hides Destination)", f"Uses '{host_no_www}' to shorten and hide the real website it sends you to."))

    if features["has_suspicious_tld"] and not trusted_hit:
        findings.append(LinkFinding("medium", "Risky Website Ending", f"Ends in '.{tld}', a website ending very frequently used by scam and spam sites."))

    if scheme == "http" and not info["scheme_omitted"]:
        sev = "high" if features["suspicious_keyword_count"] > 0 else "medium"
        findings.append(LinkFinding(sev, "Not Encrypted (HTTP)", "Uses older 'http://' instead of secure 'https://'. Never enter passwords or card details on unencrypted sites."))

    matched_words = [w for w in SUSPICIOUS_WORDS if w in (host_no_www + path + "?" + query).lower()]
    if matched_words and not is_official_brand and (features["host_suspicious_keywords"] > 0 or len(matched_words) >= 2 or scheme != "https"):
        findings.append(LinkFinding("medium", "Urgent / Account Words", f"Uses common scam-bait words ({', '.join(matched_words[:5])}) to pressure users into logging in or verifying details."))

    if features["host_digit_letter_mix"] and not trusted_hit:
        findings.append(LinkFinding("medium", "Numbers Mixed Into Website Name", "Mixes numbers and letters together in the website name (common in fake lookalike domains)."))

    if features["has_percent_encoding"] and original.count("%") >= 2:
        findings.append(LinkFinding("medium", "Hidden Encoded Text", "Uses '%' character codes to hide parts of the link text."))

    if features["has_free_hosting"] and (features["suspicious_keyword_count"] > 0 or features["has_brand_impersonation"]):
        findings.append(LinkFinding("medium", "Free Hosting + Sensitive Words", "Combines a free cloud/hosting domain with login or brand-related words."))

    if trusted_hit and not any(f.severity in ("critical", "high") for f in findings):
        findings.append(LinkFinding("info", "Well-Known Website", f"'{reg_domain}' is listed among the world's top popular websites."))

    return findings, threat_feed_hit, trusted_hit


def analyze_url(raw_url: str, bundle: dict | None, live_check: bool = False) -> dict:
    """Run complete syntax diagnostics, threat intel, ML classification, and optional DNS/SSL checks."""
    info = safe_urlsplit(raw_url)
    syntax_findings, fatal_syntax_error = _check_syntax_and_errors(raw_url, info)

    host_no_www = info["host_no_www"]
    host_parts = [p for p in host_no_www.split(".") if p]
    reg_domain = ".".join(host_parts[-2:]) if len(host_parts) >= 2 else host_no_www
    subdomains = ".".join(host_parts[:-2]) if len(host_parts) > 2 else "None"

    parsed_summary = {
        "scheme": (
            "HTTPS (Encrypted)" if info["scheme"] == "https"
            else ("HTTP (Not Encrypted)" if info["scheme"] == "http" else (info["scheme"].upper() if info["scheme"] else "Unknown"))
        ),
        "host": info["host"] or "Missing or Broken",
        "registrable_domain": reg_domain or "Missing or Broken",
        "subdomains": subdomains if subdomains != "None" else "None (Main site)",
        "path": info["path"] or "/ (Home page)",
        "query": info["query"] or "None",
    }

    if fatal_syntax_error:
        has_critical = any(f.severity == "critical" for f in syntax_findings)
        return {
            "label": "Dangerous / Broken Link" if has_critical else "Broken or Invalid Link",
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

    if "text_vectorizer" in bundle and "text_clf" in bundle:
        text_vec = bundle["text_vectorizer"].transform([canonical_url_text(info["original"])])
        char_prob = float(bundle["text_clf"].predict_proba(text_vec)[0][1])
        text_weight = float(bundle.get("text_weight", 0.25))
        phish_prob = (1.0 - text_weight) * phish_prob + text_weight * char_prob

    threat_findings, threat_feed_hit, _ = _collect_threat_signals(info, features, bundle)
    all_findings = syntax_findings + threat_findings

    if live_check:
        live_raw, redirected_url = run_live_checks(info["normalized"])
        for item in live_raw:
            all_findings.append(LinkFinding(item["severity"], item["category"], item["message"]))
        if redirected_url:
            dest_result = analyze_url(redirected_url, bundle, live_check=False)
            if dest_result["is_phishing"]:
                all_findings.append(
                    LinkFinding(
                        "high",
                        "Redirects to Risky Destination",
                        f"Following the redirect leads to '{dest_result['parsed']['host']}', which triggered: {dest_result['label']}.",
                    )
                )
                phish_prob = max(phish_prob, dest_result["risk_score"] / 100.0)

    has_critical = any(f.severity == "critical" for f in all_findings)
    has_high = any(f.severity == "high" for f in all_findings)

    # Combine ML probability with deterministic security rules so critical findings are never masked.
    risk_score = round(phish_prob * 100)
    if threat_feed_hit or has_critical:
        risk_score = max(risk_score, 95)
    elif has_high:
        risk_score = max(risk_score, 78)

    if threat_feed_hit or has_critical or risk_score >= 60:
        label = "Unsafe — Likely Scam or Phishing Link"
        risk_level = "danger"
        is_phishing = True
    elif has_high or risk_score >= 42 or sum(f.severity == "medium" for f in all_findings) >= 2:
        label = "Suspicious — Double Check Before Clicking"
        risk_level = "caution"
        is_phishing = True
    else:
        label = "Looks Safe (Likely Legitimate)"
        risk_level = "safe"
        is_phishing = False

    if not any(f.severity != "info" for f in all_findings):
        all_findings.append(
            LinkFinding(
                "info",
                "No Problems Found",
                "We checked for spelling mistakes, fake lookalike names, hacker code, and scam lists — nothing suspicious was found.",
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
