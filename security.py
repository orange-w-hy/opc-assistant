"""Security helpers: password hashing, signed client tokens, PII masking, rate limiting.

Uses only the Python standard library.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import defaultdict

# ---- Password hashing (PBKDF2-HMAC-SHA256) ----

PBKDF2_ITERATIONS = 120_000


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, iters_s, salt, expected_hex = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iters = int(iters_s)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iters)
        return hmac.compare_digest(dk.hex(), expected_hex)
    except (ValueError, TypeError):
        return False


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


# ---- Signed client session tokens (HMAC-SHA256) ----

def make_client_token(owner_id: str, secret_key: str) -> str:
    sig = hmac.new(secret_key.encode("utf-8"), owner_id.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    return f"{owner_id}.{sig}"


def verify_client_token(token: str, secret_key: str) -> str | None:
    if not token or "." not in token:
        return None
    owner_id, sig = token.rsplit(".", 1)
    if not re.fullmatch(r"u_[a-f0-9]{16,32}", owner_id):
        return None
    expected = hmac.new(secret_key.encode("utf-8"), owner_id.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(sig, expected):
        return None
    return owner_id


def new_owner_id() -> str:
    return "u_" + secrets.token_hex(12)


# ---- Chinese PII masking (protects URLs, ticket IDs, and 0532 official landlines) ----

_PROTECT_RE = re.compile(r"https?://[^\s，。；、）)》」]+|T-\d{8}-\d{4}|0532-\d{7,8}")
_ID_CARD_RE = re.compile(r"(?<!\d)([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?!\d)")
_BANK_CARD_RE = re.compile(r"(?<!\d)(\d{16,19})(?!\d)")
_MOBILE_RE = re.compile(r"(?<!\d)(1[3-9]\d)(\d{4})(\d{4})(?!\d)")
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9.-])")


def _mask_segment(seg: str) -> str:
    # Order matters: 18-digit ID & 16-19 digit bank cards before 11-digit mobiles.
    seg = _ID_CARD_RE.sub(lambda m: m.group(1)[:4] + "**********" + m.group(1)[-4:], seg)
    seg = _BANK_CARD_RE.sub(lambda m: m.group(1)[:4] + "*" * (len(m.group(1)) - 8) + m.group(1)[-4:], seg)
    seg = _MOBILE_RE.sub(lambda m: f"{m.group(1)}****{m.group(3)}", seg)

    def _mask_email(m: re.Match[str]) -> str:
        local, domain = m.group(1), m.group(2)
        if len(local) <= 1:
            return f"*@{domain}"
        if len(local) == 2:
            return f"{local[0]}*@{domain}"
        return f"{local[:2]}***@{domain}"

    seg = _EMAIL_RE.sub(_mask_email, seg)
    return seg


def mask_pii(text: str | None) -> str:
    """Mask mobile phones, ID cards, bank cards, and emails while preserving public URLs & 0532 phones."""
    if not text:
        return ""
    out: list[str] = []
    last = 0
    for m in _PROTECT_RE.finditer(text):
        if m.start() > last:
            out.append(_mask_segment(text[last : m.start()]))
        out.append(m.group(0))
        last = m.end()
    if last < len(text):
        out.append(_mask_segment(text[last:]))
    return "".join(out)


def contains_pii(text: str | None) -> bool:
    if not text:
        return False
    return mask_pii(text) != text


# ---- Simple in-memory login brute-force limiter ----

class LoginRateLimiter:
    def __init__(self, max_attempts: int = 8, window_sec: int = 300):
        self.max_attempts = max_attempts
        self.window_sec = window_sec
        self._lock = threading.Lock()
        self._fails: dict[str, list[float]] = defaultdict(list)

    def is_blocked(self, key: str) -> bool:
        now_ts = time.monotonic()
        with self._lock:
            recent = [t for t in self._fails.get(key, []) if now_ts - t < self.window_sec]
            self._fails[key] = recent
            return len(recent) >= self.max_attempts

    def record_failure(self, key: str) -> None:
        now_ts = time.monotonic()
        with self._lock:
            recent = [t for t in self._fails.get(key, []) if now_ts - t < self.window_sec]
            recent.append(now_ts)
            self._fails[key] = recent

    def reset(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)


# ---- CSV helper with BOM & formula-injection protection ----

def format_csv(rows: list[dict], headers: list[str]) -> str:
    def esc(v) -> str:
        s = "" if v is None else str(v)
        if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
            s = "'" + s
        return '"' + s.replace('"', '""') + '"'

    lines = [",".join(esc(h) for h in headers)]
    for row in rows:
        lines.append(",".join(esc(row.get(h, "")) for h in headers))
    return "\ufeff" + "\r\n".join(lines)
