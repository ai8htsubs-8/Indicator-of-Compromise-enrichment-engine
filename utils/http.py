import time
import requests
from typing import Dict, Optional

class Http:
    def __init__(self, timeout: int = 15, retries: int = 3, backoff: float = 1.5):
        if retries < 1 or timeout <= 0 or backoff < 0:
            raise ValueError("HTTP retries and timeout must be positive; backoff cannot be negative.")
        self.timeout = timeout
        self.retries = retries
        self.backoff = backoff

    def get(self, url: str, headers: Optional[Dict] = None, params: Optional[Dict] = None):
        last_err = None
        for attempt in range(self.retries):
            try:
                r = requests.get(url, headers=headers, params=params, timeout=self.timeout)
                r.raise_for_status()
                return r.json()
            except (requests.RequestException, ValueError) as e:
                last_err = e
                if attempt + 1 < self.retries:
                    time.sleep(self.backoff * (attempt + 1))
        raise last_err
