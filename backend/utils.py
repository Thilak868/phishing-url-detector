"""
Feature extraction for phishing URL detection.
Extracts 20 features from a URL for ML classification.
"""

import re
import math
import urllib.parse
from typing import Dict, List


# Suspicious keywords commonly found in phishing URLs
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification",
    "secure", "security", "account", "update", "confirm",
    "bank", "banking", "paypal", "amazon", "apple", "google",
    "facebook", "microsoft", "netflix", "ebay", "support",
    "alert", "suspended", "locked", "restore", "recover",
    "password", "credential", "authenticate", "wallet", "crypto",
    "prize", "winner", "claim", "free", "bonus", "reward",
    "invoice", "refund", "tax", "irs", "gov", "official",
]

TRUSTED_TLDS = {".com", ".org", ".net", ".edu", ".gov", ".io", ".co"}

IP_PATTERN = re.compile(
    r"^(\d{1,3}\.){3}\d{1,3}$"
)


def get_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    total = len(s)
    return -sum((v / total) * math.log2(v / total) for v in freq.values())


def extract_features(url: str) -> Dict[str, float]:
    """
    Extract 20 features from a URL.
    Returns a dict of feature_name -> value.
    """
    features = {}

    # --- Parse URL ---
    try:
        parsed = urllib.parse.urlparse(url if "://" in url else "http://" + url)
    except Exception:
        parsed = urllib.parse.urlparse("http://invalid")

    scheme = parsed.scheme or ""
    netloc = parsed.netloc or ""
    path = parsed.path or ""
    query = parsed.query or ""
    full_url = url

    # Strip port from netloc for domain analysis
    domain = netloc.split(":")[0] if netloc else ""
    hostname = domain.lstrip("www.")

    # 1. URL length (longer = more suspicious)
    features["url_length"] = len(full_url)

    # 2. Number of dots in full URL
    features["dot_count"] = full_url.count(".")

    # 3. Has @ symbol (used to obscure true domain)
    features["has_at_symbol"] = 1 if "@" in netloc else 0

    # 4. Has hyphen in domain
    features["has_hyphen"] = 1 if "-" in domain else 0

    # 5. HTTPS or not
    features["is_https"] = 1 if scheme == "https" else 0

    # 6. Number of subdomains
    parts = domain.split(".")
    features["subdomain_count"] = max(0, len(parts) - 2)

    # 7. IP address as domain
    features["has_ip_address"] = 1 if IP_PATTERN.match(domain) else 0

    # 8. Number of suspicious keywords in URL
    url_lower = full_url.lower()
    features["suspicious_keyword_count"] = sum(
        1 for kw in SUSPICIOUS_KEYWORDS if kw in url_lower
    )

    # 9. Path length
    features["path_length"] = len(path)

    # 10. Number of query parameters
    features["query_param_count"] = len(urllib.parse.parse_qs(query))

    # 11. Number of slashes in path
    features["slash_count"] = path.count("/")

    # 12. Domain length
    features["domain_length"] = len(domain)

    # 13. Has encoded characters (% encoding - common in phishing)
    features["has_encoding"] = 1 if "%" in full_url else 0

    # 14. Digit ratio in domain
    digits = sum(1 for c in domain if c.isdigit())
    features["domain_digit_ratio"] = digits / len(domain) if domain else 0

    # 15. Special character count (excluding /, ., -)
    special = re.findall(r"[^a-zA-Z0-9/.\-_~:?#\[\]@!$&'()*+,;=%]", full_url)
    features["special_char_count"] = len(special)

    # 16. Shannon entropy of domain (random domains = high entropy)
    features["domain_entropy"] = get_entropy(domain)

    # 17. Has redirect pattern (multiple http/https in URL)
    features["has_redirect"] = 1 if full_url.lower().count("http") > 1 else 0

    # 18. Has double slash in path (path confusion)
    features["has_double_slash"] = 1 if "//" in path else 0

    # 19. Port present (unusual ports = suspicious)
    features["has_nonstandard_port"] = (
        1 if ":" in netloc and netloc.split(":")[-1].isdigit()
        and netloc.split(":")[-1] not in ("80", "443") else 0
    )

    # 20. TLD suspiciousness (uncommon TLDs)
    tld = "." + domain.split(".")[-1] if "." in domain else ""
    features["suspicious_tld"] = 0 if tld in TRUSTED_TLDS else 1

    return features


def features_to_vector(features: Dict[str, float]) -> List[float]:
    """Convert feature dict to ordered list for model input."""
    FEATURE_ORDER = [
        "url_length", "dot_count", "has_at_symbol", "has_hyphen",
        "is_https", "subdomain_count", "has_ip_address", "suspicious_keyword_count",
        "path_length", "query_param_count", "slash_count", "domain_length",
        "has_encoding", "domain_digit_ratio", "special_char_count", "domain_entropy",
        "has_redirect", "has_double_slash", "has_nonstandard_port", "suspicious_tld",
    ]
    return [features.get(k, 0) for k in FEATURE_ORDER]


def analyze_url(url: str) -> Dict:
    """
    Full analysis of a URL.
    Returns features, vector, and human-readable risk factors.
    """
    features = extract_features(url)
    vector = features_to_vector(features)

    # Build risk factor explanations
    risk_factors = []
    safe_factors = []

    if features["has_ip_address"]:
        risk_factors.append("Uses raw IP address instead of domain name")
    if features["has_at_symbol"]:
        risk_factors.append("Contains @ symbol (used to obscure true destination)")
    if features["url_length"] > 75:
        risk_factors.append(f"Unusually long URL ({features['url_length']} chars)")
    if features["subdomain_count"] > 2:
        risk_factors.append(f"Excessive subdomains ({int(features['subdomain_count'])})")
    if features["suspicious_keyword_count"] >= 3:
        risk_factors.append(f"Multiple suspicious keywords detected ({int(features['suspicious_keyword_count'])})")
    if features["has_redirect"]:
        risk_factors.append("Contains redirect patterns")
    if features["suspicious_tld"] and not features["is_https"]:
        risk_factors.append("Suspicious TLD with no HTTPS")
    if features["domain_entropy"] > 3.8:
        risk_factors.append(f"High domain entropy (randomized domain, score: {features['domain_entropy']:.2f})")
    if features["has_encoding"]:
        risk_factors.append("URL contains encoded characters")
    if features["has_nonstandard_port"]:
        risk_factors.append("Non-standard port detected")
    if features["domain_digit_ratio"] > 0.3:
        risk_factors.append("Domain contains many digits (unusual)")

    if features["is_https"] and not features["has_ip_address"]:
        safe_factors.append("Uses HTTPS encryption")
    if features["subdomain_count"] <= 1:
        safe_factors.append("Normal subdomain structure")
    if features["suspicious_keyword_count"] == 0:
        safe_factors.append("No suspicious keywords found")
    if features["url_length"] <= 75:
        safe_factors.append("Normal URL length")

    return {
        "features": features,
        "vector": vector,
        "risk_factors": risk_factors,
        "safe_factors": safe_factors,
    }
