"""Small shared helpers used across modules."""

from __future__ import annotations

import hashlib
import random
import re
import string
from urllib.parse import quote, urlparse

import httpx

# A small, modern, realistic UA pool. Several endpoints (e.g. Mozilla accounts)
# deliberately reject browser-like UAs from non-browser clients, so modules can
# request the neutral Passenger UA when needed.
NEUTRAL_UA = "Passenger/1.8.3 (+https://github.com/KadirKayacan/Passenger)"

UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
]

CHALLENGE_MARKERS = (
    "just a moment...",
    "cf-chl",
    "cf_chl",
    "attention required! | cloudflare",
    "checking your browser before accessing",
    "enable javascript and cookies to continue",
    "captcha-delivery.com",
    "px-captcha",
    "access denied",
    "request blocked",
    "unusual traffic from your computer",
    "our systems have detected unusual traffic",
    "please verify you are a human",
    "your request has been blocked",
    "incapsula incident",
    "request unsuccessful",
    "errors.edgesuite.net",
)


def md5(text: str) -> str:
    return hashlib.md5(text.strip().lower().encode("utf-8")).hexdigest()


def sha256(text: str) -> str:
    return hashlib.sha256(text.strip().lower().encode("utf-8")).hexdigest()


def origin(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def url_encode(text: str) -> str:
    return quote(text, safe="")


def random_token(length: int = 16, alphabet: str = string.ascii_lowercase + string.digits) -> str:
    return "".join(random.choice(alphabet) for _ in range(length))


def random_username(length: int = 14) -> str:
    return "psgr" + random_token(length, string.ascii_lowercase + string.digits)


def is_challenge_response(status_code: int, text: str, headers: object | None = None) -> bool:
    """Detect common bot-wall / captcha interstitials from raw parts."""

    if status_code not in (403, 407, 429, 503):
        return False
    try:
        lowered = (text or "")[:6000].lower()
    except Exception:
        return False
    if any(marker in lowered for marker in CHALLENGE_MARKERS):
        return True
    try:
        if headers is not None and str(headers.get("cf-mitigated", "")).lower() == "challenge":  # type: ignore[union-attr]
            return True
    except Exception:
        pass
    return False


def looks_like_challenge(response: httpx.Response) -> bool:
    """Detect common bot-wall / captcha interstitials."""

    try:
        text = response.text
    except Exception:
        text = ""
    return is_challenge_response(response.status_code, text, response.headers)


def snippet(text: str, limit: int = 140) -> str:
    cleaned = re.sub(r"\s+", " ", (text or "")).strip()
    return cleaned[:limit]


def first_json(response: httpx.Response) -> object | None:
    try:
        return response.json()
    except Exception:
        return None
