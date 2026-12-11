import logging
from ipaddress import ip_address
from typing import Optional, Dict
from urllib.parse import quote
from utils.http import Http
from utils.cache import Cache
from . import provider_name

OTX_BASE = "https://otx.alienvault.com/api/v1"
logger = logging.getLogger(__name__)

@provider_name("otx")
def enrich(indicator: str, ioc_type: str, api_key: Optional[str], http: Http, cache: Cache) -> Optional[Dict]:
    if not api_key or not api_key.strip():
        return None
    cached = cache.get("otx", indicator)
    if cached:
        return cached

    if ioc_type == "ip":
        try:
            provider_type = f"IPv{ip_address(indicator).version}"
        except ValueError:
            return None
    elif ioc_type == "domain":
        provider_type = "domain"
    elif ioc_type == "url":
        provider_type = "url"
    elif ioc_type == "hash":
        provider_type = "file"
    else:
        return None

    url = f"{OTX_BASE}/indicators/{provider_type}/{quote(indicator, safe='')}/general"
    headers = {"X-OTX-API-KEY": api_key}
    try:
        data = http.get(url, headers=headers)
        cache.set("otx", indicator, data)
        return data
    except Exception as exc:
        logger.warning("OTX lookup unavailable (%s).", type(exc).__name__)
        return None
