"""Passive hostname parsing: IDNA, eTLD+1, edit distance, homoglyph folding."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

# Second-level public suffixes that are not registrable as eTLD+1.
_MULTI_PART_SUFFIXES = frozenset(
    {
        "com.tr",
        "org.tr",
        "net.tr",
        "gov.tr",
        "bel.tr",
        "gen.tr",
        "web.tr",
        "av.tr",
        "dr.tr",
        "k12.tr",
        "pol.tr",
        "tel.tr",
        "tv.tr",
        "bbs.tr",
        "name.tr",
        "info.tr",
        "biz.tr",
        "tel.tr",
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "net.uk",
        "me.uk",
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "gov.au",
        "co.jp",
        "or.jp",
        "ne.jp",
        "ac.jp",
        "go.jp",
        "co.nz",
        "net.nz",
        "org.nz",
        "co.za",
        "com.br",
        "com.mx",
        "co.in",
        "com.sg",
        "com.hk",
        "com.tw",
        "co.kr",
        "com.ar",
        "com.ua",
        "com.pl",
        "co.id",
        "com.my",
        "com.vn",
        "co.th",
        "com.pe",
        "com.pk",
        "com.ng",
        "com.eg",
        "com.sa",
        "ac.ir",
        "co.il",
        "com.cy",
    }
)

_CONFUSABLE = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "һ": "h",
        "ԁ": "d",
        "ɡ": "g",
        "ı": "i",
        "і": "i",
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "¡": "i",
        "ß": "b",
        "ø": "o",
        "ó": "o",
        "ò": "o",
        "ö": "o",
        "á": "a",
        "à": "a",
        "ä": "a",
        "é": "e",
        "è": "e",
        "ê": "e",
        "í": "i",
        "ì": "i",
        "ï": "i",
        "ú": "u",
        "ù": "u",
        "ü": "u",
        "ñ": "n",
        "ç": "c",
        "ℓ": "l",
        "ⅼ": "l",
        "Ⅰ": "i",
        "ⅰ": "i",
        "ρ": "p",
        "α": "a",
        "ε": "e",
        "ο": "o",
        "ν": "v",
        "μ": "u",
        "τ": "t",
        "κ": "k",
        "η": "n",
        "ω": "w",
    }
)

_VOWELS = "aeiou"


@dataclass(frozen=True)
class ParsedHost:
    raw: str
    unicode: str
    ascii: str
    labels: tuple[str, ...]
    tokens: tuple[str, ...]
    etld1: str
    public_suffix: str
    name: str  # registrable label (examplebrand of examplebrand.com.tr)
    is_punycode: bool


def normalize_host(host: str | None) -> str:
    d = (host or "").strip().lower().rstrip(".")
    if d.startswith("www."):
        d = d[4:]
    return d


def decode_idna(host: str) -> tuple[str, bool]:
    """Return (unicode host, used_punycode)."""
    host = normalize_host(host)
    if not host:
        return "", False
    used = False
    parts: list[str] = []
    for label in host.split("."):
        if label.startswith("xn--"):
            used = True
            try:
                parts.append(label.encode("ascii").decode("idna"))
            except Exception:  # noqa: BLE001
                parts.append(label)
        else:
            parts.append(label)
    return ".".join(parts), used


def fold_confusable(text: str) -> str:
    t = unicodedata.normalize("NFKD", (text or "").lower())
    t = "".join(ch for ch in t if not unicodedata.combining(ch))
    t = t.translate(_CONFUSABLE)
    return t


def split_etld1(host: str) -> tuple[str, str, str]:
    """Return (etld+1, public_suffix, registrable_name)."""
    host = normalize_host(host)
    if not host:
        return "", "", ""
    labels = host.split(".")
    if len(labels) == 1:
        return host, "", host
    last2 = ".".join(labels[-2:])
    if last2 in _MULTI_PART_SUFFIXES and len(labels) >= 3:
        suffix = last2
        etld1 = ".".join(labels[-3:])
        name = labels[-3]
        return etld1, suffix, name
    suffix = labels[-1]
    etld1 = last2
    name = labels[-2]
    return etld1, suffix, name


def tokenize_host(host: str) -> tuple[str, ...]:
    unicode_host, _ = decode_idna(host)
    parts = re.split(r"[.\-_]+", unicode_host)
    return tuple(p for p in parts if p)


def parse_host(host: str) -> ParsedHost:
    raw = normalize_host(host)
    unicode_host, puny = decode_idna(raw)
    ascii_host = raw
    etld1, suffix, name = split_etld1(unicode_host)
    labels = tuple(unicode_host.split(".")) if unicode_host else tuple()
    tokens = tokenize_host(unicode_host)
    return ParsedHost(
        raw=raw,
        unicode=unicode_host,
        ascii=ascii_host,
        labels=labels,
        tokens=tokens,
        etld1=etld1,
        public_suffix=suffix,
        name=name,
        is_punycode=puny,
    )


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    if abs(len(a) - len(b)) > 8:
        return max(len(a), len(b))
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            ins = cur[j - 1] + 1
            delete = prev[j] + 1
            sub = prev[j - 1] + (0 if ca == cb else 1)
            cur.append(min(ins, delete, sub))
        prev = cur
    return prev[-1]


def is_vowel_swap(a: str, b: str) -> bool:
    if len(a) != len(b) or a == b:
        return False
    def squash(s: str) -> str:
        return "".join(ch if ch not in _VOWELS else "*" for ch in s)

    if squash(a) != squash(b):
        return False
    diffs = sum(1 for x, y in zip(a, b) if x != y)
    return 1 <= diffs <= 3


def is_transposition(a: str, b: str) -> bool:
    if len(a) != len(b) or a == b:
        return False
    diffs = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
    if len(diffs) != 2:
        return False
    i, j = diffs
    return j == i + 1 and a[i] == b[j] and a[j] == b[i]


def brand_tokens(target_domain: str, keywords: list[str] | None, brand_texts: list[str] | None) -> list[str]:
    """Longer tokens first so 'examplebrand' wins over 'ex'."""
    seen: set[str] = set()
    out: list[str] = []
    parsed = parse_host(target_domain)
    for raw in [parsed.name, *(keywords or []), *(brand_texts or [])]:
        tok = re.sub(r"\s+", "", (raw or "").strip().lower())
        tok, _ = decode_idna(tok) if "." in tok else (tok, False)
        tok = tok.strip(".-_")
        if len(tok) < 3 or tok in seen:
            continue
        seen.add(tok)
        out.append(tok)
    out.sort(key=lambda s: (-len(s), s))
    return out
