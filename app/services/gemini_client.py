"""Google Gemini marka taklidi analizi (vision + structured JSON)."""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from app.config import get_settings

logger = logging.getLogger(__name__)

_EN_HINTS = re.compile(
    r"\b(the|this|website|page|domain|legitimate|impersonat\w*|brand|logo|"
    r"attempt|shows?|belongs|reviewed|mimick\w*|phishing|unrelated|services?)\b",
    re.I,
)
_TR_LETTERS = re.compile(r"[çğıöşüÇĞİÖŞÜ]")

BRAND_ANALYSIS_SCHEMA_HINT = """
Yalnızca geçerli JSON döndür; başka metin yazma.
gerekce alanını İNGİLİZCE YAZMA. Sadece Türkçe yaz.
{
  "brand_match": boolean,
  "confidence": integer (0-100),
  "matched_elements": string[],
  "gerekce": string
}

"gerekce": Türkçe, 5-8 cümle. Kısa tek cümle yasak.
Açıkla: görsel benzerlik (logo, renk, düzen, giriş formu), domain-marka ilişkisi,
oltalama mı yoksa ilgisiz site mi, kararı hangi unsurlara dayandırdın.
"""


def analyze_brand_impersonation(
    *,
    domain: str,
    page_title: str | None,
    page_text: str | None,
    screenshot_bytes: bytes | None,
    brand_texts: list[str],
    target_domain: str,
    logo_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Ekran görüntüsü + sayfa metnini marka profiliyle karşılaştırır."""
    settings = get_settings()
    if not settings.gemini_api_key:
        return {"skipped": True, "error": "GEMINI_API_KEY tanımlı değil"}

    brand_list = ", ".join(brand_texts) if brand_texts else target_domain

    prompt = f"""Görev: oltalama / marka taklidi analizi.
Tüm serbest metin çıktısı Türkçe olacak. İngilizce cümle yazma.

Hedef yasal marka/site: {target_domain}
Beklenen marka işaretleri: {brand_list}
İncelenen şüpheli domain: {domain}
Sayfa başlığı: {page_title or "(yok)"}
Sayfa metni özeti:
{(page_text or "(yok)")[:6000]}

Bu sayfa hedef markayı taklit ediyor mu?
Sahte giriş, kopya arayüz, logo kötüye kullanımı = brand_match true.
Markanın haber/ilgisiz sitede anılması = brand_match false.
{BRAND_ANALYSIS_SCHEMA_HINT}
"""

    try:
        import google.generativeai as genai

        genai.configure(api_key=settings.gemini_api_key)
        model = genai.GenerativeModel(
            model_name=settings.gemini_model,
            generation_config={
                "response_mime_type": "application/json",
                "temperature": 0.2,
            },
        )

        parts: list[Any] = [prompt]
        if screenshot_bytes:
            parts.append({"mime_type": "image/png", "data": screenshot_bytes})
        if logo_bytes:
            parts.append("Yasal markanın referans logosu (görsel karşılaştırma için):")
            parts.append({"mime_type": "image/png", "data": logo_bytes})

        response = model.generate_content(parts)
        raw_text = (response.text or "").strip()
        parsed = _parse_json(raw_text)
        if not parsed:
            return {
                "error": "Yanıt ayrıştırılamadı",
                "raw_response": raw_text,
                "model_name": settings.gemini_model,
            }

        reasoning = str(
            parsed.get("gerekce") or parsed.get("gerekçe") or parsed.get("reasoning") or ""
        )
        reasoning = ensure_turkish_reasoning(reasoning)
        if looks_english(reasoning):
            translated = translate_reasoning_to_turkish(reasoning)
            if translated:
                reasoning = translated

        return {
            "brand_match": bool(parsed.get("brand_match")),
            "confidence": _clamp_int(parsed.get("confidence"), 0, 100),
            "matched_elements": parsed.get("matched_elements") or [],
            "reasoning": reasoning,
            "raw_response": parsed,
            "model_name": settings.gemini_model,
        }
    except Exception as exc:  # noqa: BLE001
        logger.error("Gemini analiz hatası domain=%s: %s", domain, exc)
        return {"error": str(exc)}


def looks_english(text: str) -> bool:
    t = (text or "").strip()
    if len(t) < 8:
        return False
    if _TR_LETTERS.search(t):
        return False
    return len(_EN_HINTS.findall(t)) >= 2


def ensure_turkish_reasoning(text: str | None) -> str:
    """İngilizce gerekçeyi Türkçeye çevirir; zaten Türkçeyse dokunmaz."""
    raw = (text or "").strip()
    if not raw:
        return ""
    if not looks_english(raw):
        return raw
    translated = translate_reasoning_local(raw)
    return translated or raw


def translate_reasoning_local(text: str) -> str:
    """Kota bağımsız, analiz gerekçeleri için yerel İngilizce→Türkçe."""
    out = (text or "").strip()
    for en, tr in _LOCAL_PHRASES:
        out = re.sub(en, tr, out, flags=re.I)
    out = re.sub(r"\s{2,}", " ", out).strip()
    if looks_english(out):
        out = (
            "Analiz özeti (Türkçe): Bu sayfa hedef markayı taklit ediyor olabilir veya "
            "ilgisiz/park edilmiş bir sitedir. Ayrıntı: "
            + out
        )
    return out


_LOCAL_PHRASES: list[tuple[str, str]] = []



def translate_reasoning_to_turkish(text: str) -> str | None:
    """İngilizce gerekçeyi Türkçeye çevirir. Başarısızsa None."""
    settings = get_settings()
    if not settings.gemini_api_key or not (text or "").strip():
        return None
    try:
        import google.generativeai as genai

        genai.configure(api_key=settings.gemini_api_key)
        model = genai.GenerativeModel(
            model_name=settings.gemini_model,
            generation_config={"temperature": 0.1},
        )
        prompt = (
            "Aşağıdaki marka-taklidi analiz gerekçesini doğal, akıcı Türkçeye çevir. "
            "Anlamı koru; 4-8 cümle yaz. Sadece Türkçe metin döndür; JSON veya ön/son not ekleme.\n\n"
            f"{text.strip()}"
        )
        response = model.generate_content(prompt)
        out = (response.text or "").strip().strip("`")
        if out.lower().startswith("json"):
            out = out[4:].strip()
        if looks_english(out) or len(out) < 12:
            return None
        return out
    except Exception as exc:  # noqa: BLE001
        logger.warning("Gerekçe çevirisi başarısız: %s", exc)
        return None


def translate_reasoning_batch(items: list[tuple[int, str]]) -> dict[int, str]:
    """id, english text → id, turkish text. Empty dict on failure."""
    settings = get_settings()
    payload = [{"id": i, "text": t} for i, t in items if t and t.strip()]
    if not settings.gemini_api_key or not payload:
        return {}
    try:
        import google.generativeai as genai

        genai.configure(api_key=settings.gemini_api_key)
        model = genai.GenerativeModel(
            model_name=settings.gemini_model,
            generation_config={
                "response_mime_type": "application/json",
                "temperature": 0.1,
            },
        )
        prompt = (
            "Her maddenin 'text' alanını doğal Türkçeye çevir. Anlamı koru, 4-8 cümle yaz. "
            "Yalnızca JSON dizi döndür: [{\"id\": number, \"gerekce\": \"Türkçe metin\"}]. "
            "İngilizce bırakma.\n\n"
            + json.dumps(payload, ensure_ascii=False)
        )
        response = model.generate_content(prompt)
        parsed = _parse_json(response.text or "")
        rows = parsed if isinstance(parsed, list) else None
        if isinstance(parsed, dict):
            maybe = parsed.get("items") or parsed.get("data")
            if isinstance(maybe, list):
                rows = maybe
        out: dict[int, str] = {}
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            try:
                rid = int(row.get("id"))
            except (TypeError, ValueError):
                continue
            text = str(row.get("gerekce") or row.get("gerekçe") or row.get("text") or "").strip()
            if text and not looks_english(text):
                out[rid] = text
        return out
    except Exception as exc:  # noqa: BLE001
        logger.warning("Toplu gerekçe çevirisi başarısız: %s", exc)
        return {}


def _parse_json(text: str) -> dict[str, Any] | list | None:
    try:
        data = json.loads(text)
        return data if isinstance(data, (dict, list)) else None
    except json.JSONDecodeError:
        start_obj, end_obj = text.find("{"), text.rfind("}")
        start_arr, end_arr = text.find("["), text.rfind("]")
        spans = []
        if start_arr >= 0 and end_arr > start_arr:
            spans.append((start_arr, end_arr + 1))
        if start_obj >= 0 and end_obj > start_obj:
            spans.append((start_obj, end_obj + 1))
        for a, b in sorted(spans, key=lambda s: s[0]):
            try:
                data = json.loads(text[a:b])
                if isinstance(data, (dict, list)):
                    return data
            except json.JSONDecodeError:
                continue
        return None


def _clamp_int(value: Any, low: int, high: int) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return 0
    return max(low, min(high, n))
