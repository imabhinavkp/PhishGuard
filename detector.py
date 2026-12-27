from urllib.parse import urlparse


def is_valid_url(url):
    if not url or " " in url:
        return False
    try:
        check_url = url if "://" in url else "http://" + url
        domain = urlparse(check_url).hostname or ""
    except ValueError:
        return False

    # A valid web address needs a dot (like example.com) and cannot start/end with one
    if "." not in domain or domain.startswith(".") or domain.endswith("."):
        return False
    return True


def analyze_url(url):
    score = 0
    reasons = []
    url_lower = url.lower()

    check_url = url_lower if "://" in url_lower else "http://" + url_lower
    parsed = urlparse(check_url)
    domain = parsed.hostname or ""
    is_ip = bool(domain and domain.replace(".", "").isdigit())

    # Extract readable URL parts for the breakdown panel
    if url_lower.startswith("https://"):
        protocol = "HTTPS (Encrypted)"
    elif url_lower.startswith("http://"):
        protocol = "HTTP (Not Encrypted)"
    else:
        protocol = "Not Specified"

    path = parsed.path if parsed.path else "/"

    # Rule 1: Check for HTTPS
    if not url_lower.startswith("https://"):
        score += 2
        reasons.append("Does not start with HTTPS (unencrypted connection).")

    # Rule 2: Check URL length
    if len(url) > 75:
        score += 1
        reasons.append("URL is unusually long (over 75 characters).")

    # Rule 3: Check for '@' symbol
    if "@" in url:
        score += 3
        reasons.append("Contains an '@' symbol, which can hide the real website.")

    # Rule 4: Check if domain is a raw IP address
    if is_ip:
        score += 3
        reasons.append("Uses a raw IP address instead of a normal website name.")

    # Rule 5: Check for too many hyphens in the domain
    if domain.count("-") >= 3:
        score += 1
        reasons.append("Domain contains many hyphens, a common trick in fake links.")

    # Rule 6: Check for common phishing keywords
    suspicious_words = ["login", "verify", "update", "secure", "account", "bank", "free", "password"]
    found_words = [word for word in suspicious_words if word in url_lower]
    if found_words:
        score += 1
        reasons.append(f"Contains suspicious keyword(s): {', '.join(found_words)}.")

    # Rule 7: Check for too many subdomains (extra dots in the domain)
    if domain and not is_ip and domain.count(".") >= 3:
        score += 2
        reasons.append("Has too many subdomains, often used to disguise fake websites.")

    # Rule 8: Check for URL shorteners
    shorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "is.gd", "cutt.ly"]
    if domain in shorteners:
        score += 2
        reasons.append("Uses a URL shortener, which hides the true destination website.")

    # Rule 9: Check for high-risk domain endings
    risky_tlds = (".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".zip")
    if domain.endswith(risky_tlds):
        score += 2
        reasons.append("Uses a domain ending frequently abused by phishing sites.")

    # Rule 10: Check for possible brand impersonation
    brands = {
        "google": ["google.com", "google.co.in"],
        "paypal": ["paypal.com"],
        "amazon": ["amazon.com", "amazon.in"],
        "apple": ["apple.com"],
        "microsoft": ["microsoft.com"],
        "instagram": ["instagram.com"],
        "netflix": ["netflix.com"],
        "facebook": ["facebook.com"],
        "whatsapp": ["whatsapp.com"]
    }
    for brand, official_domains in brands.items():
        if brand in url_lower:
            is_official = any(
                domain == official or domain.endswith("." + official)
                for official in official_domains
            )
            if not is_official:
                score += 3
                reasons.append(f"Mentions '{brand}', but the link is not an official {brand} domain.")
                break

    # Decide final risk level based on total score
    if score >= 4:
        risk = "High Risk"
    elif score >= 2:
        risk = "Medium Risk"
    else:
        risk = "Low Risk"

    # Convert score into a percentage (10% to 100%) for the visual risk meter
    meter_percent = min(100, max(10, score * 15))

    return {
        "url": url,
        "score": score,
        "risk": risk,
        "meter_percent": meter_percent,
        "reasons": reasons,
        "breakdown": {
            "protocol": protocol,
            "domain": domain,
            "path": path,
            "length": len(url)
        }
    }