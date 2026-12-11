import re
from ipaddress import ip_address
from urllib.parse import urlsplit


DOMAIN = re.compile(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+")
URL = re.compile(r"https?://[^\s]+", re.IGNORECASE)
HASH = re.compile(r"(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})")

def classify_ioc(value: str) -> str:
    v = value.strip()
    if URL.fullmatch(v):
        try:
            return "url" if urlsplit(v).hostname else "unknown"
        except ValueError:
            return "unknown"
    try:
        ip_address(v)
        return "ip"
    except ValueError:
        pass
    if HASH.fullmatch(v):
        return "hash"
    # Malformed numeric IPs must not fall through to the domain matcher.
    if re.fullmatch(r"[0-9.]+", v):
        return "unknown"
    if DOMAIN.fullmatch(v):
        return "domain"
    return "unknown"
