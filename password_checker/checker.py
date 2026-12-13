"""Core logic for estimating password strength.

The score combines three ideas every security student should know:

1. **Entropy** - log2(charset_size ** length). More length and a bigger
   character set mean more guesses for an attacker.
2. **Known-bad passwords** - attackers try leaked-password lists first, so a
   password on such a list is weak no matter how "complex" it looks.
3. **Patterns** - repeated characters, keyboard walks and sequences reduce the
   real search space far below the naive entropy figure.
"""
from __future__ import annotations

import math
import re
import string
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Set

_COMMON_FILE = Path(__file__).with_name("common_passwords.txt")

SEQUENCES = [
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
]

# Guesses per second for an offline attack on a fast, unsalted hash (rough figure).
OFFLINE_GUESSES_PER_SECOND = 1e10


def load_common_passwords(path: Path = _COMMON_FILE) -> Set[str]:
    with open(path, encoding="utf-8") as fh:
        return {line.strip().lower() for line in fh if line.strip()}


_COMMON = load_common_passwords()


@dataclass
class PasswordReport:
    password_length: int
    charset_size: int
    entropy_bits: float
    score: int  # 0 (very weak) .. 4 (very strong)
    label: str
    crack_time: str
    warnings: List[str] = field(default_factory=list)
    suggestions: List[str] = field(default_factory=list)


def charset_size(password: str) -> int:
    size = 0
    if any(c in string.ascii_lowercase for c in password):
        size += 26
    if any(c in string.ascii_uppercase for c in password):
        size += 26
    if any(c in string.digits for c in password):
        size += 10
    if any(c in string.punctuation for c in password):
        size += len(string.punctuation)
    if any(ord(c) > 127 or c == " " for c in password):
        size += 100  # rough allowance for spaces / unicode
    return size


def entropy_bits(password: str) -> float:
    size = charset_size(password)
    if not password or size == 0:
        return 0.0
    return len(password) * math.log2(size)


def has_sequence(password: str, min_len: int = 4) -> bool:
    low = password.lower()
    for seq in SEQUENCES:
        for s in (seq, seq[::-1]):
            for i in range(len(s) - min_len + 1):
                if s[i : i + min_len] in low:
                    return True
    return False


def has_repeats(password: str, min_run: int = 3) -> bool:
    return re.search(r"(.)\1{%d,}" % (min_run - 1), password) is not None


def human_time(seconds: float) -> str:
    if seconds < 1:
        return "instantly"
    units = [("years", 31_536_000), ("days", 86_400), ("hours", 3_600), ("minutes", 60), ("seconds", 1)]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if name == "years" and value > 1e6:
                return "millions of years+"
            return f"{value:,.0f} {name}"
    return "instantly"


def _deleet(password: str) -> str:
    table = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "@": "a", "$": "s", "7": "t"})
    return password.lower().translate(table)


def check_password(password: str) -> PasswordReport:
    warnings: List[str] = []
    suggestions: List[str] = []
    bits = entropy_bits(password)

    is_common = password.lower() in _COMMON or _deleet(password) in _COMMON
    if is_common:
        warnings.append("This password appears in common leaked-password lists.")
        bits = min(bits, 10.0)
    if has_sequence(password):
        warnings.append("Contains a predictable sequence (e.g. 'abcd', '1234', 'qwer').")
        bits *= 0.75
    if has_repeats(password):
        warnings.append("Contains repeated characters (e.g. 'aaa').")
        bits *= 0.8

    if len(password) < 12:
        suggestions.append("Use at least 12 characters - length matters most.")
    if charset_size(password) < 62:
        suggestions.append("Mix lowercase, uppercase, digits and symbols, or use a long passphrase.")
    if is_common:
        suggestions.append("Never reuse a password that has appeared in a breach.")
    suggestions.append("Use a password manager to generate and store unique passwords.")

    if bits < 28:
        score, label = 0, "very weak"
    elif bits < 36:
        score, label = 1, "weak"
    elif bits < 60:
        score, label = 2, "fair"
    elif bits < 80:
        score, label = 3, "strong"
    else:
        score, label = 4, "very strong"

    guesses = 2 ** bits / 2  # on average an attacker finds it halfway through
    return PasswordReport(
        password_length=len(password),
        charset_size=charset_size(password),
        entropy_bits=round(bits, 1),
        score=score,
        label=label,
        crack_time=human_time(guesses / OFFLINE_GUESSES_PER_SECOND),
        warnings=warnings,
        suggestions=suggestions,
    )
