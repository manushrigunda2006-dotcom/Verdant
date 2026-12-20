"""Normalization and multi-format PII matching utilities."""

from __future__ import annotations

import re
from typing import Any

# Matches Indian-style and generic phone numbers in free text, e.g.:
# 9999912402, +91 99999 12402, 099999-12402, +91-9999912402, (99999) 12402
PHONE_CANDIDATE_RE = re.compile(r"(?:\+?\d[\d\s\-().]{8,16}\d)")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


def normalize_phone(value: str | None) -> str:
    """Return canonical last-10-digit phone number (empty if not phone-like)."""
    if not value:
        return ""
    digits = re.sub(r"\D", "", str(value))
    if len(digits) == 10:
        return digits
    if len(digits) == 11 and digits.startswith("0"):
        return digits[1:]
    if len(digits) == 12 and digits.startswith("91"):
        return digits[2:]
    if len(digits) == 13 and digits.startswith("091"):
        return digits[3:]
    if len(digits) > 10:
        return digits[-10:]
    return digits


def normalize_email(value: str | None) -> str:
    return str(value or "").strip().lower()


def normalize_text(value: str | None) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(value or "").lower()).strip()


def phone_variants(canonical_phone: str) -> set[str]:
    p = normalize_phone(canonical_phone)
    if len(p) != 10:
        return {canonical_phone} if canonical_phone else set()
    return {
        p,
        f"+91 {p[:5]} {p[5:]}",
        f"0{p[:5]}-{p[5:]}",
        f"+91-{p}",
        f"+91{p}",
        f"0{p}",
        f"{p[:5]} {p[5:]}",
        f"{p[:5]}-{p[5:]}",
    }


def extract_phones_from_text(text: str) -> list[tuple[str, str]]:
    """Return list of (raw_match, normalized_10_digit) found in free text."""
    results: list[tuple[str, str]] = []
    for m in PHONE_CANDIDATE_RE.finditer(text or ""):
        raw = m.group(0)
        norm = normalize_phone(raw)
        if len(norm) == 10:
            results.append((raw, norm))
    return results


def phone_matches(candidate: str | None, target_canonical: str) -> bool:
    if not candidate or not target_canonical:
        return False
    return normalize_phone(candidate) == normalize_phone(target_canonical)


def text_contains_phone(text: str | None, target_canonical: str) -> list[str]:
    target = normalize_phone(target_canonical)
    if not text or len(target) != 10:
        return []
    hits: list[str] = []
    for raw, norm in extract_phones_from_text(text):
        if norm == target and raw not in hits:
            hits.append(raw)
    return hits


def text_contains_user_id(text: str | None, user_id: str) -> bool:
    if not text or not user_id:
        return False
    return bool(re.search(rf"(?<![A-Za-z0-9_]){re.escape(user_id)}(?![A-Za-z0-9_])", text))


def text_contains_email(text: str | None, email: str | None) -> bool:
    em = normalize_email(email)
    if not text or not em or em.endswith("@anonymized.local"):
        return False
    return em in text.lower()


def text_contains_name(text: str | None, name: str | None) -> bool:
    if not text or not name or name.startswith("[ERASED"):
        return False
    return bool(re.search(rf"(?i)(?<![A-Za-z]){re.escape(name.strip())}(?![A-Za-z])", text))


def text_contains_address(text: str | None, address: str | None) -> bool:
    if not text or not address or address.startswith("[ERASED"):
        return False
    na = normalize_text(address)
    if len(na) < 6:
        return False
    return na in normalize_text(text)


def mask_email(email: str | None) -> str:
    if not email or "@" not in email:
        return email or ""
    local, domain = email.split("@", 1)
    if len(local) <= 2:
        masked = local[0] + "*"
    else:
        masked = local[:2] + "***"
    return f"{masked}@{domain}"


def mask_phone(phone: str | None) -> str:
    p = normalize_phone(phone)
    if len(p) != 10:
        return "[hidden]"
    return f"{p[:2]}******{p[-2:]}"


def is_erased_marker(value: Any) -> bool:
    if value is None:
        return True
    s = str(value).strip()
    return s == "" or s.startswith("[ERASED") or s.endswith("@anonymized.local")


def redact_free_text(text: str, user_profile: dict[str, Any]) -> str:
    """Redact known PII formats for a specific user from a free-text string."""
    out = text or ""
    phone_norm = normalize_phone(user_profile.get("phone"))
    email = user_profile.get("email") or ""
    name = user_profile.get("name") or ""
    address = user_profile.get("address") or ""

    if len(phone_norm) == 10:
        for raw, norm in reversed(extract_phones_from_text(out)):
            if norm == phone_norm:
                out = out.replace(raw, "[ERASED_PHONE]")
    if email and not is_erased_marker(email):
        out = re.sub(re.escape(email), "[ERASED_EMAIL]", out, flags=re.IGNORECASE)
    if address and not is_erased_marker(address):
        out = re.sub(re.escape(address), "[ERASED_ADDRESS]", out, flags=re.IGNORECASE)
    if name and not is_erased_marker(name):
        out = re.sub(rf"(?<![A-Za-z]){re.escape(name)}(?![A-Za-z])", "[ERASED_NAME]", out, flags=re.IGNORECASE)
    return out
