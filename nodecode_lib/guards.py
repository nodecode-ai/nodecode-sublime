"""Privacy guardrails, redaction, prompt cache key hashing, and response unwrapping."""

import fnmatch
import hashlib
import os
import re
from typing import Iterable, Optional, Sequence, Tuple
from urllib.parse import urlparse


DEFAULT_BLOCKED_PATTERNS = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*id_rsa*",
    "*id_ed25519*",
    "*.kdbx",
    "*credentials*",
    "*secret*",
)

_LOOPBACK_HOSTS = frozenset(("localhost", "127.0.0.1", "::1"))

_SECRET_PATTERNS = (
    re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-]{8,}"),
    re.compile(r"\b(nc_[A-Za-z0-9_\-]{8,})\b"),
    re.compile(r"\b(sk-[A-Za-z0-9_\-]{12,})\b"),
)

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>\s*", re.DOTALL | re.IGNORECASE)
_FENCED_BLOCK_RE = re.compile(
    r"^\s*```[^\n]*\n(.*?)\n?```\s*$",
    re.DOTALL,
)


def validate_base_url(base_url: str) -> str:
    """Normalize and validate an OpenAI-compatible API base URL.

    Allows HTTPS endpoints and cleartext HTTP only for loopback hosts
    (localhost, 127.0.0.1, ::1) so API keys are never sent unencrypted
    across a network.
    """
    cleaned = (base_url or "").strip().rstrip("/")
    if not cleaned:
        raise ValueError("base_url must not be empty")
    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("base_url must include a valid hostname")
    if scheme == "https":
        return cleaned
    if scheme == "http" and host in _LOOPBACK_HOSTS:
        return cleaned
    raise ValueError(
        "base_url must use https:// (http:// is allowed only for localhost/127.0.0.1/::1)"
    )


def is_blocked_path(
    file_path: Optional[str],
    patterns: Sequence[str] = DEFAULT_BLOCKED_PATTERNS,
) -> Optional[str]:
    """Return the matching pattern if file_path looks like a sensitive file."""
    if not file_path:
        return None
    normalized = file_path.replace("\\", "/")
    basename = os.path.basename(normalized).lower()
    if not basename:
        return None
    for raw_pattern in patterns:
        pattern = str(raw_pattern).strip().lower()
        if pattern and fnmatch.fnmatchcase(basename, pattern):
            return raw_pattern
    return None


def truncate_content(text: str, max_chars: int) -> Tuple[str, bool]:
    """Truncate text to max_chars if positive, returning (result, was_truncated)."""
    if max_chars <= 0 or len(text) <= max_chars:
        return text, False
    omitted = len(text) - max_chars
    notice = "\n\n[... truncated {} characters by max_input_chars ...]".format(omitted)
    return text[:max_chars] + notice, True


def redact_secrets(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Scrub API keys and Bearer tokens from diagnostic or error text."""
    if not text:
        return ""
    scrubbed = str(text)
    for secret in extra_secrets:
        if secret and len(secret) >= 6:
            scrubbed = scrubbed.replace(secret, "[REDACTED]")
    scrubbed = _SECRET_PATTERNS[0].sub(r"\1[REDACTED]", scrubbed)
    scrubbed = _SECRET_PATTERNS[1].sub("[REDACTED]", scrubbed)
    scrubbed = _SECRET_PATTERNS[2].sub("[REDACTED]", scrubbed)
    return scrubbed


def build_prompt_cache_key(
    prefix: str,
    scope: str,
    model: str,
) -> str:
    """Build an opaque deterministic prompt_cache_key without leaking local paths."""
    safe_prefix = re.sub(r"[^a-zA-Z0-9_\-]", "", (prefix or "sublime"))[:24] or "sublime"
    digest = hashlib.sha256(
        "{}\0{}\0{}".format(safe_prefix, model or "", scope or "scratch").encode("utf-8")
    ).hexdigest()[:24]
    return "{}-{}".format(safe_prefix, digest)


def extract_code_replacement(text: str) -> str:
    """Strip reasoning blocks and outer Markdown fences from an edit response."""
    cleaned = _THINK_BLOCK_RE.sub("", text or "").strip()
    match = _FENCED_BLOCK_RE.match(cleaned)
    if match:
        return match.group(1)
    return cleaned
