from typing import Callable, Dict

_REGISTRY: Dict[str, Callable] = {}

def provider_name(name: str):
    def deco(fn):
        _REGISTRY[name] = fn
        return fn
    return deco

def get_provider(name: str) -> Callable:
    return _REGISTRY[name]

def all_providers():
    return list(_REGISTRY.keys())


# Import built-ins after defining the decorator so their registrations execute.
from . import virustotal, otx, abuseipdb  # noqa: E402,F401
