import base64
import logging
from typing import Optional, Dict
from urllib.parse import quote
from utils.http import Http
from utils.cache import Cache
from . import provider_name

VT_BASE = "https://www.virustotal.com/api/v3"
SUPPORTED = {"ip": "ip_addresses", "domain": "domains", "url": "urls", "hash": "files"}
logger = logging.getLogger(__name__)

@provider_name("virustotal")
def enrich(indicator: str, ioc_type: str, api_key: Optional[str], http: Http, cache: Cache) -> Optional[Dict]:
    if not api_key or not api_key.strip() or ioc_type not in SUPPORTED:
        return None
    cached = cache.get("virustotal", indicator)
    if cached:
        return cached
    headers = {"x-apikey": api_key}
    identifier = indicator
    if ioc_type == "url":
        # https://docs.virustotal.com/reference/url
        identifier = base64.urlsafe_b64encode(indicator.encode("utf-8")).decode("ascii").rstrip("=")
    url = f"{VT_BASE}/{SUPPORTED[ioc_type]}/{quote(identifier, safe='')}"
    try:
        data = http.get(url, headers=headers)
        cache.set("virustotal", indicator, data)
        return data
    except Exception as exc:
        logger.warning("VirusTotal lookup unavailable (%s).", type(exc).__name__)
        return None
