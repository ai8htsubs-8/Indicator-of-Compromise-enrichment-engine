"""Shared local analysis used by the CLI and browser application."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
import tomllib

from providers import get_provider
from schemas import EnrichedIOC, ProviderFinding
from utils.cache import Cache
from utils.classify import classify_ioc
from utils.http import Http


ROOT = Path(__file__).resolve().parent
MAX_INDICATORS = 25
PROVIDERS = {
    "virustotal": {"label": "VirusTotal", "supported": ["ip", "domain", "url", "hash"]},
    "otx": {"label": "AlienVault OTX", "supported": ["ip", "domain", "url", "hash"]},
    "abuseipdb": {"label": "AbuseIPDB", "supported": ["ip"]},
}


def load_config(path=None):
    path = Path(path) if path else ROOT / "config.toml"
    if not path.exists():
        return {"providers": {}, "engine": {}}
    try:
        with path.open("rb") as handle:
            config = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError):
        raise ValueError("Unable to read config.toml. Check its TOML syntax and file permissions.") from None
    if not isinstance(config.get("providers", {}), dict) or not isinstance(config.get("engine", {}), dict):
        raise ValueError("Configuration needs [providers] and [engine] tables.")
    return config


def provider_key(config, name):
    value = config.get("providers", {}).get(name, "")
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or value.upper().startswith("YOUR_"):
        return None
    return value


def provider_status(config):
    return [{"id": name, **meta, "configured": bool(provider_key(config, name))}
            for name, meta in PROVIDERS.items()]


def validate_indicators(value, limit=MAX_INDICATORS):
    if isinstance(value, str):
        value = value.splitlines()
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError("Enter one indicator per line or provide a JSON array of strings.")
    indicators = list(dict.fromkeys(item.strip() for item in value if item.strip()))
    if not indicators:
        raise ValueError("Enter at least one indicator.")
    if limit is not None and len(indicators) > limit:
        raise ValueError(f"Analyze up to {limit} unique indicators at a time.")
    if any(len(item) > 4096 or any(ord(char) < 32 for char in item) for item in indicators):
        raise ValueError("Indicators must be single lines of up to 4096 characters without control characters.")
    return indicators


def render_markdown(report):
    lines = ["# IOC Enrichment Summary", "", f"Generated: {report['generated_at']}",
             f"Indicators: {report['total']}", f"Mode: {report['mode']}", "",
             "Missing findings do not establish that an indicator is safe.", ""]
    for item in report["enrichments"]:
        indicator = item["indicator"].replace("`", "\\`").replace("<", "&lt;").replace(">", "&gt;")
        lines.extend([f"## `{indicator}`", "", f"Type: {item['ioc_type']}"])
        if not item["lookups"]:
            lines.append("Provider lookups: not requested (classification only).")
        for lookup in item["lookups"]:
            lines.append(f"- {PROVIDERS[lookup['provider']]['label']}: {lookup['message']}")
        lines.append("")
    return "\n".join(lines)


def analyze_indicators(indicators, selected_providers, config=None, limit=MAX_INDICATORS):
    indicators = validate_indicators(indicators, limit)
    if not isinstance(selected_providers, list) or not all(isinstance(name, str) and name in PROVIDERS for name in selected_providers):
        raise ValueError("Select only VirusTotal, OTX, or AbuseIPDB providers.")
    selected_providers = list(dict.fromkeys(selected_providers))
    config = load_config() if config is None else config
    active = [name for name in selected_providers if provider_key(config, name)]
    settings = config.get("engine", {})
    try:
        timeout = min(30, max(1, float(settings.get("timeout", 10))))
        retries = min(3, max(1, int(settings.get("retries", 1))))
        backoff = min(3, max(0, float(settings.get("backoff", 1))))
    except (TypeError, ValueError, OverflowError):
        raise ValueError("Engine timeout, retries, and backoff must be valid numbers.") from None
    http = Http(timeout=timeout, retries=retries, backoff=backoff)
    cache = Cache(str(ROOT / ".cache")) if active else None

    def process(indicator):
        kind = classify_ioc(indicator)
        findings, lookups = [], []
        for name in selected_providers:
            if kind not in PROVIDERS[name]["supported"]:
                status, message = "unsupported", "This provider does not support this indicator type."
            elif name not in active:
                status, message = "not_configured", "Not checked: add this provider's API key to config.toml."
            else:
                try:
                    data = get_provider(name)(indicator, kind, provider_key(config, name), http, cache)
                    if data:
                        findings.append(ProviderFinding(provider=name, raw=data).model_dump(mode="json"))
                        status, message = "ok", "Provider data returned. Review the response for details."
                    else:
                        status, message = "no_data", "No data returned; the provider may have no record or the request may have failed."
                except Exception:
                    # Do not expose request headers or API keys through errors.
                    status, message = "error", "Provider lookup failed. Check configuration or try again later."
            lookups.append({"provider": name, "status": status, "message": message})
        result = EnrichedIOC(indicator=indicator, ioc_type=kind, findings=findings).model_dump(mode="json")
        result["lookups"] = lookups
        return result

    if active and len(indicators) > 1:
        with ThreadPoolExecutor(max_workers=4) as pool:
            enrichments = list(pool.map(process, indicators))
    else:
        enrichments = [process(indicator) for indicator in indicators]
    warnings = []
    if not active:
        warnings.append("Classification only: no live provider lookups were made. Configure API keys and select providers to enrich indicators.")
    if any(name not in active for name in selected_providers):
        warnings.append("Selected providers without API keys were skipped.")
    if any(item["ioc_type"] == "unknown" for item in enrichments):
        warnings.append("Unrecognized indicators are marked unknown and are not sent to providers.")
    if any(lookup["status"] in {"no_data", "error"} for item in enrichments for lookup in item["lookups"]):
        warnings.append("Some provider lookups returned no usable data. This is not a clean or safe verdict.")
    by_type = {}
    for item in enrichments:
        by_type[item["ioc_type"]] = by_type.get(item["ioc_type"], 0) + 1
    report = {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "total": len(enrichments), "by_type": by_type, "enrichments": enrichments,
              "mode": "enrichment" if active else "classification", "warnings": warnings}
    report["markdown"] = render_markdown(report)
    return report
