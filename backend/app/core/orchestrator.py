"""Agentic tool use döngüsü — projenin kalbi (v3 Bölüm 8).

Döngü: LLM sorgu üretir → SPL Guard denetler (regex + AST, fail-closed) →
(onay modu açıksa kullanıcı onayı) → Splunk'ta async çalıştırılır →
summarizer küçültür (+ rare events) → maskeleme → güvenilmeyen-veri
çerçevesiyle tool result olarak LLM'e döner. Model ya yeni sorgu ister ya da
nihai analizi yazar.

Anthropic API uyumluluk kuralları (bilinçli tasarım):
- Her `tool_use` bloğu için AYNI user mesajında eşleşen bir `tool_result`
  döner — guard reddi, onay reddi ve hatalar da tool_result olarak gider,
  hiçbir tool_use cevapsız bırakılmaz.
- Paralel tool çağrılarının tüm sonuçları TEK user mesajında toplanır.
- Context pruning mesaj silmez; eski tool_result gövdelerini yerinde özetler
  (bkz. conversation.prune_old_tool_results).
- Assistant turn'ü, modelin döndürdüğü text + tool_use bloklarıyla aynen
  geçmişe eklenir (_to_content_blocks).
"""
import json
from dataclasses import dataclass
from typing import AsyncIterator

from app.config import settings
from app.core.approval import wait_for_approval
from app.core.conversation import prune_old_tool_results
from app.llm.base import LLMProvider, LLMResponse, ToolCall
from app.llm.prompts import SIEM_TOOLS, build_system_prompt
from app.security.framing import frame_untrusted
from app.security.masking import Masker
from app.security.spl_guard import AST_UNVERIFIED, SPLGuard
from app.siem.base import QueryProgress, QueryResult, SIEMAdapter
from app.siem.schema_discovery import get_cached_schema
from app.core.query_cache import get_cache as _get_query_cache
from app.storage.audit import audit
from app.summarizer import summarize_result
from app.siem.schema_discovery import get_cached_schema as _get_cached_schema_for_check
import re

# Bir index adına benzeyen ama HOSTNAME olma ihtimali yüksek pattern'ler
# (rakamla biten kısa harfli adlar, "dc", "srv", "web", "sql", "app" öneki)
_HOSTNAME_LIKE_RE = re.compile(
    r"index\s*=\s*"
    r"(?P<v>[a-zA-Z_-]*?(?:dc|srv|web|sql|app|host|pc|ws|dsktp|desktop|"
    r"lap|laptop|db|ad|fs|dns|dhcp|mail|exch)[a-zA-Z0-9_-]*\d+[a-zA-Z0-9_-]*)",
    re.IGNORECASE,
)


_CODE_FENCE_RE = re.compile(r"```[a-zA-Z]*\s*```|```.*?```", re.DOTALL)


def _is_trivial_answer(text: str | None) -> bool:
    """Cevap boş ya da anlamsız mı? (qwen2.5-coder gibi kod modelleri tool
    sonucundan sonra bazen boş ```json``` bloğu basıp bırakıyor — kullanıcıya
    hiçbir şey söylemeyen bu çıktıyı yakalayıp düz-metin sentez retry tetikler.)

    Kriter uzunluk DEĞİL: kod bloğu çıkarıldıktan sonra hiç harf/rakam
    kalmıyorsa trivial. Böylece "Bitti." gibi kısa ama geçerli cevaplar
    tetiklemez; "```json```" gibi salt-kod/boş çıktılar yakalanır.
    """
    if not text:
        return True
    stripped = _CODE_FENCE_RE.sub("", text)
    return re.search(r"[^\W\d_]|\d", stripped) is None


# Boş final cevabında düz-metin sentez için modele verilen açık talimat.
_SYNTH_INSTRUCTION = (
    "Yukarıdaki tool sonuçlarını kullanarak kullanıcının sorusuna TÜRKÇE, "
    "DÜZ METİN bir cevap yaz. Kod bloğu, JSON ya da SPL YAZMA. Şunları açıkla: "
    "ne bulundu (hangi değer kaç kez), öne çıkan nokta, kısa bir güvenlik "
    "yorumu ve öneri. Sonuç 0 satırsa bunu açıkça söyle. Boş cevap verme, "
    "yeni tool çağrısı yapma."
)


def _detect_field_name_mistakes(spl: str) -> str | None:
    """Windows Security log'unda yaygın alan-adı hataları yakala.
    Model 0 sonuç aldığında bu ipucu tool_result'a eklenir; bir sonraki turda
    model doğru alan adını seçer.
    """
    # Hem `alan=X` filtresi hem de `stats ... by alan` yakalanmalı.
    # coalesce(...) içinde geçen alanları ipucu olarak sayma (kasıtlı fallback).
    has_coalesce = "coalesce" in spl.lower()
    hints = []
    if re.search(r"\bsrc_ip\b", spl) and not has_coalesce:
        hints.append("`src_ip` yerine `IpAddress` dene (XmlWinEventLog'da kaynak IP alanı `IpAddress`)")
    if re.search(r"\buser\b", spl) and not re.search(r"\buser_agent\b", spl) and not has_coalesce:
        hints.append("`user` yerine `TargetUserName` dene (XmlWinEventLog'da kullanıcı alanı)")
    if re.search(r"\bAccount_Name\b", spl) and not has_coalesce:
        hints.append("`Account_Name` (eski düz-metin WinEventLog) yerine `TargetUserName` dene "
                     "(XmlWinEventLog formatında karşılığı budur)")
    if re.search(r"\bComputerName\b", spl) and not has_coalesce:
        hints.append("`ComputerName` (eski düz-metin WinEventLog) yerine `Computer` dene "
                     "(XmlWinEventLog formatında karşılığı budur)")
    if re.search(r"\bprocess_name\b", spl):
        hints.append("`process_name` yerine `NewProcessName` dene (4688 event'inde)")
    # `latest=@d` (bugünün BAŞLANGICI) göreli bir earliest ile birlikteyse
    # bugünkü olayları HARİÇ tutar — "son 24 saat" sorgularında en sık 0-sonuç
    # sebebi. latest'i tamamen kaldır (ya da latest=now yap).
    if re.search(r"latest\s*=\s*@(d|w|mon|y)\b", spl) and re.search(r"earliest\s*=\s*-\d", spl):
        hints.append("`latest=@d` BUGÜNÜ hariç tutar (günün başlangıcına kadar bakar). "
                     "'Son N saat/gün' için `latest`'i KALDIR — sadece `earliest=-24h` kullan.")
    if not hints:
        return None
    return "0 sonuç — olası sebep: " + " · ".join(hints)


# Kullanıcı "X indexi/indexinde/index'inde" derse X **INDEX'tir**.
# Model yine de `index=main host=*X*` yazarsa yakala (llama3.1:8b refleks bug'ı).
_USER_INDEX_INTENT_RE = re.compile(
    r"\b(?P<name>[a-zA-Z][a-zA-Z0-9_-]{1,30})\s+"
    r"(?:index(?:'?in?d?e?|i|ine|inde)|indeks(?:'?in?d?e?|i|ine|inde))",
    re.IGNORECASE,
)


def _user_index_intent_hint(question: str, spl: str) -> str | None:
    """Kullanıcı "web indexinde" derse X=web bir INDEX'tir; model `host=*web*`
    yazarsa yakala. Frontend'de görülen gerçek bug (llama3.1:8b)."""
    m = _USER_INDEX_INTENT_RE.search(question or "")
    if not m:
        return None
    name = m.group("name")
    # Yakalanan kelime yaygın Türkçe dolgu ise atla
    if name.lower() in {"bu", "o", "şu", "ne", "hangi", "her", "bir", "aynı", "farklı"}:
        return None
    spl_lower = spl.lower()
    # Model index=X kullanıyorsa sorun yok
    if re.search(rf"\bindex\s*=\s*{re.escape(name)}\b", spl_lower):
        return None
    # Model host=X ya da host=*X* kullanıyorsa refleks bug — yakala
    if re.search(rf"\bhost\s*=\s*\*?{re.escape(name)}\*?", spl_lower):
        return (f"'{name}' kullanıcı tarafından INDEX olarak söylendi "
                f"('{name} indexinde' ifadesi). `host=*{name}*` YAZMA — "
                f"`index={name}` biçiminde tekrar dene.")
    return None


_SPINE_KEY_RE = re.compile(
    r"\b(?:index|sourcetype|source|eventcode|earliest|latest)=\S+", re.IGNORECASE)


def _build_control_query(spl: str) -> str | None:
    """0-sonuç doğrulaması için üst-küme sayım sorgusu üretir.

    Sessiz yanlış-negatif savunması (RCA: 'Silent False Negative'). Boş dönen
    sorgunun pipeline'ını ve dar filtrelerini atıp yalnızca index/sourcetype/
    EventCode/zaman OMURGASINI bırakır. Bu üst küme > 0 dönerse, asıl sorgunun
    boşluğu ŞÜPHELİdir (yanlış alan adı ya da aşırı dar filtre) — 'kayıt yok'
    değildir. `| stats count as n` ile sayılır.

    Parantezli boolean gruplar (`(index=a OR index=b)`, `(EventCode=4720 OR ...)`)
    aynen korunur; parantez DIŞINDAKİ omurga-dışı `alan=değer` filtreleri (yanlış
    alan adı adayı) atılır. None dönerse güvenli kontrol kurulamadı — atlanır.
    """
    base = spl.split("|", 1)[0]
    parts: list[str] = re.findall(r"\([^)]*\)", base)        # boolean gruplar aynen
    base_noparen = re.sub(r"\([^)]*\)", " ", base)           # parantezleri çıkar
    parts += _SPINE_KEY_RE.findall(base_noparen)             # kalan omurga terimleri

    if not any("index=" in p.lower() for p in parts):
        return None
    if not any(re.match(r"earliest=", p, re.IGNORECASE) for p in parts):
        parts.append("earliest=0")                           # guard zaman aralığı zorunlu
    return "search " + " ".join(parts) + " | stats count as n"


async def _run_control_count(siem: SIEMAdapter, control_spl: str) -> int | None:
    """Kontrol sorgusunu çalıştırıp `n` (toplam olay sayısı) döndürür.
    Hata olursa None (doğrulama atlanır — asıl akışı bloklamaz)."""
    try:
        final = None
        async for item in siem.run_query(control_spl, timeout=settings.query_timeout_seconds):
            if isinstance(item, QueryResult):
                final = item
        if final and final.rows:
            return int(str(final.rows[0].get("n", "0")).strip() or "0")
        return 0
    except Exception:
        return None


def _hostname_as_index_hint(spl: str) -> str | None:
    """Modelin `index=<hostname>` hatası yapıp yapmadığını yakalar.

    Cache'te bilinen index listesi varsa oradaki hariçler HATA olarak işaretlenir;
    cache boşsa hostname'e benzeyen pattern'lere göre karar verilir. Yakalanırsa
    modele döndürülecek spesifik "bunu yaptın" mesajı üretilir.
    """
    schema = _get_cached_schema_for_check()
    known = {i.lower() for i in (schema.indexes if schema else [])}
    for m in re.finditer(r"index\s*=\s*(?P<v>[a-zA-Z0-9_*-]+)", spl, re.IGNORECASE):
        value = m.group("v").lower()
        if value in {"*", "_*", "main"}:
            continue
        if known and value not in known:
            return (f"'{value}' bilinen bir index değil. Bilinen index'ler: "
                    f"{', '.join(sorted(known))}. '{value}' muhtemelen bir "
                    f"HOSTNAME — sorguyu `index=main host={value}` biçiminde tekrar dene.")
        if not known and _HOSTNAME_LIKE_RE.search(spl):
            return (f"'{value}' bir HOSTNAME'e benziyor (rakamla biten, dc/srv/web "
                    "gibi bir önek içeren ad). Bunu `index=` olarak yazma; "
                    f"`index=main host={value}` biçiminde tekrar dene.")
    return None


@dataclass
class Event:
    """SSE'ye akacak olay: progress, sorgu onay isteği, nihai cevap parçası..."""
    type: str      # "status" | "query_pending" | "query_progress" | "answer" | "error"
    data: dict


# --- Dinamik iterasyon bütçesi (Bölüm 8.1) ---------------------------------
QUICK_HINTS = ("kaç", "sayısı", "ne demek", "ne anlama", "how many", "what does")
# "kaç" içerse bile şu ifadeler işi hunt'a çevirir — ortam keşfi/çoklu deneme
# gerektirir, quick'in 2 iterasyonu yetmez.
DEEP_OVERRIDES = ("toplam", "bu zamana kadar", "tüm zaman", "hiç", "tarafından",
                  "lateral", "brute", "kimler", "hangi hostlar")


def resolve_iteration_budget(question: str, mode: str) -> int:
    if mode == "quick":
        return settings.max_iterations_quick    # 2
    if mode == "deep":
        return settings.max_iterations_deep     # 8
    # auto: kaba sınıflandırma — UI'da kullanıcı "derin analiz" anahtarıyla ezebilir
    q = question.lower()
    if any(h in q for h in DEEP_OVERRIDES):
        return settings.max_iterations_deep
    if any(h in q for h in QUICK_HINTS) and len(q) < 80:
        return settings.max_iterations_quick
    return settings.max_iterations_deep


# ---------------------------------------------------------------------------
async def run_agent(
    question: str,
    history: list[dict],
    llm: LLMProvider,
    siem: SIEMAdapter,
    user_id: str,
    conversation_id: str,
    masker: Masker | None = None,
    mode: str = "auto",     # "quick" | "deep" | "auto"
) -> AsyncIterator[Event]:

    schema = get_cached_schema()
    system = build_system_prompt(schema, siem.query_language)
    messages = history + [{"role": "user", "content": question}]

    guard = SPLGuard(siem)                  # verdict cache konuşma boyunca yaşar
    max_iters = resolve_iteration_budget(question, mode)
    empty_tracker = {"count": 0}            # boş sonuç politikası sayacı (8.1)

    for _iteration in range(max_iters):
        # Context pruning: eski tool result'ları YERİNDE özetle (Bölüm 8.2)
        messages = prune_old_tool_results(messages, keep_last=settings.context_prune_after)

        # Model routing (Bölüm 8.3): SPL üretimi/döngü içi işler FAST
        response = await llm.chat(system=system, messages=messages,
                                   tools=SIEM_TOOLS, tier="fast")

        # Model nihai cevabını verdiyse: opsiyonel smart re-synthesis + bitir
        if response.stop_reason != "tool_use":
            answer = response.text or ""
            # Smart re-synthesis: kalitatif final için büyük modelle tekrar üret.
            # fast==smart ise no-op, +1 çağrı yok gibi. Tool sonucu içermeyen
            # ilk turda anlamsız (soru direkt cevaplanabildi), skiplenir.
            if settings.enable_smart_synthesis and _has_tool_results(messages):
                smart = await llm.chat(system=system, messages=messages,
                                        tools=None, tier="smart")
                if smart.text:
                    answer = smart.text
            # Boş/anlamsız final + tool sonucu varsa: düz-metin sentez retry.
            # (qwen-coder tool sonrası boş ```json``` basabiliyor — kullanıcı
            # boş ekran görmesin.) Tek retry; tools=None → yeni sorgu üretemez.
            if _is_trivial_answer(answer) and _has_tool_results(messages):
                await audit(user_id, conversation_id, "empty_answer_resynthesis", {})
                retry = await llm.chat(
                    system=system,
                    messages=messages + [{"role": "user", "content": _SYNTH_INSTRUCTION}],
                    tools=None, tier="smart",
                )
                if not _is_trivial_answer(retry.text):
                    answer = retry.text
            if masker:
                answer = masker.unmask_text(answer)
            await audit(user_id, conversation_id, "final_answer", {"length": len(answer)})
            yield Event("answer", {"text": answer})
            return

        # Model tool çağırdı — assistant turn'ü aynen geçmişe ekle
        messages.append({"role": "assistant", "content": _to_content_blocks(response)})

        # TÜM tool çağrılarının sonuçları tek user mesajında toplanır
        tool_results: list[dict] = []
        for call in response.tool_calls:
            if call.name == "run_siem_query":
                result_payload = "SORGU SONUÇSUZ: bilinmeyen hata."
                async for ev in _handle_query(
                    call, siem, guard, masker, user_id, conversation_id,
                    empty_tracker, question,
                ):
                    if isinstance(ev, Event):
                        yield ev             # progress/onay olayları SSE'ye akar
                    else:
                        result_payload = ev  # tool result string'i
                tool_results.append(_tool_result(call.id, result_payload))
            elif call.name == "lookup_mitre_technique":
                info = lookup_mitre(call.arguments.get("technique_id", ""))
                tool_results.append(
                    _tool_result(call.id, json.dumps(info, ensure_ascii=False))
                )
            else:
                # Bilinmeyen tool da cevapsız bırakılmaz (API kuralı)
                tool_results.append(
                    _tool_result(call.id, f"Bilinmeyen tool: {call.name}", is_error=True)
                )

        messages.append({"role": "user", "content": tool_results})

    # Bütçe bitti — kullanıcıya sertçe "çöktü" demektense, LLM'e bir kurtarma
    # çağrısı yap: eldeki bulgulardan bir cevap üret ve neyin denenmediğini söyle.
    # Bu çağrıda tool listesi VERİLMEZ; model tool_use üretemez, sadece text döner.
    async for ev in _budget_recovery(
        llm, system, messages, masker, user_id, conversation_id
    ):
        yield ev


async def _budget_recovery(llm, system, messages, masker, user_id, conversation_id):
    """Bütçe bitince: model tool'suz bir final tur çalıştırır ve
    kısmî analizini + hangi yönde ilerlenmesi gerektiğini yazar."""
    prompt = (
        "İterasyon bütçen doldu ve nihai analize ulaşamadın. Yeni tool çağrısı "
        "yapamazsın. ELİNDEKİ mevcut tool_result'lardan yola çıkarak:\n"
        "1) Şu ana kadar ne bulduğunu özetle (0 sonuç aldıysan bunu açıkça yaz).\n"
        "2) Denediğin sorguların NEDEN 0 sonuç döndürmüş OLABİLECEĞİNİ değerlendir "
        "(ör. hostname'i index yazmak, `-1h` çok dar, EventCode yerine jenerik "
        "string kullanmak).\n"
        "3) Kullanıcıya SPESİFİK bir sonraki adım öner (bir zaman aralığı, "
        "bir sorgu şablonu). Analiz bitirmiş gibi davranma."
    )
    messages = messages + [{"role": "user", "content": prompt}]
    try:
        # Bütçe kurtarma nihai bir sentez — smart model ile üret
        response = await llm.chat(system=system, messages=messages,
                                   tools=None, tier="smart")
    except Exception as e:
        await audit(user_id, conversation_id, "budget_recovery_error", {"error": str(e)})
        yield Event("error", {"message": "Maksimum sorgu sayısına ulaşıldı, "
                                         "analiz tamamlanamadı."})
        return

    answer = response.text or "Maksimum sorgu sayısına ulaşıldı, analiz tamamlanamadı."
    if masker:
        answer = masker.unmask_text(answer)
    await audit(user_id, conversation_id, "budget_recovery_answer", {"length": len(answer)})
    yield Event("answer", {"text": answer})


# ---------------------------------------------------------------------------
async def _handle_query(
    call: ToolCall,
    siem: SIEMAdapter,
    guard: SPLGuard,
    masker: Masker | None,
    user_id: str,
    conversation_id: str,
    empty_tracker: dict,
    question: str = "",
):
    """Tek bir sorgu çağrısının tam yaşam döngüsü:
    guard(regex) → guard(AST) → syntax → onay → çalıştır → özetle → çerçevele.

    Event yield eder (SSE'ye akar) ve EN SON bir str yield eder (tool result).
    """
    query = call.arguments["query"]
    purpose = call.arguments.get("purpose", "")

    # 0a) Kullanıcı-index-intent yakalayıcı — "X indexinde" derken model
    # `host=*X*` yazarsa yakala (llama3.1:8b refleks bug'ı).
    intent_hint = _user_index_intent_hint(question, query)
    if intent_hint:
        await audit(user_id, conversation_id, "user_index_intent_missed",
                    {"query": query, "question": question, "hint": intent_hint})
        yield f"SORGU HATALI (kullanıcı niyeti kaçırıldı): {intent_hint}"
        return

    # 0b) Hostname-as-index yakalayıcı — küçük modellerin (llama3.1 8B)
    # sistem prompt'unda "hostname index değil" talimatına rağmen `index=dc01`
    # yazma refleksini burada yakalarız. Guard'a dokunmayan, sadece bir tur
    # atlatan "sen bunu yaptın" geri bildirimi.
    hint = _hostname_as_index_hint(query)
    if hint:
        await audit(user_id, conversation_id, "hostname_as_index",
                    {"query": query, "hint": hint})
        yield f"SORGU HATALI (yaygın hata yakalandı): {hint}"
        return

    # 1) Guard katman 1 — regex/yapısal ön eleme (lokal, ms).
    # Adapter'a delege: SPL adapter'ı SPL kurallarını, ES|QL adapter'ı ES|QL
    # kurallarını uygular. Orchestrator dil bilmez.
    verdict = siem.regex_guard(query)
    await audit(user_id, conversation_id, "query_proposed",
                {"query": query, "allowed": verdict.allowed, "reason": verdict.reason})
    if not verdict.allowed:
        yield f"SORGU REDDEDİLDİ (güvenlik denetimi): {verdict.reason}. Farklı bir sorgu dene."
        return

    # 2) SPL Guard — katman 2: AST denetimi (parser çıktısı, fail-closed, cache'li)
    ast_verdict = await guard.check_ast(query)
    await audit(user_id, conversation_id, "query_ast_check",
                {"query": query, "allowed": ast_verdict.allowed,
                 "reason": ast_verdict.reason})
    if not ast_verdict.allowed:
        if AST_UNVERIFIED in ast_verdict.warnings and settings.require_query_approval:
            # Parser cevap vermedi — sorgu yalnızca regex denetiminden geçti.
            # Onay modalında kırmızı bantla gösterilir, karar kullanıcının.
            verdict.warnings.append(
                "AST DOĞRULANAMADI — parser cevap vermedi, sorgu yalnızca "
                "regex denetiminden geçti"
            )
            # Syntax da doğrulanamadı; parser'a tek şans daha ver
            ok, msg = await siem.validate_query(query)
            if not ok:
                yield f"SORGU SÖZDİZİMİ HATALI: {msg}. Düzeltip tekrar dene."
                return
        else:
            yield (f"SORGU REDDEDİLDİ (AST denetimi): {ast_verdict.reason}. "
                   "Farklı bir sorgu dene.")
            return
    # AST geçtiyse syntax zaten doğrulanmıştır (aynı parser çağrısı ayrıştırdı)
    # — verdict cache sayesinde parser'a ikinci bir HTTP isteği atılmaz.

    # 3) Human-in-the-loop onay (ayarlanabilir)
    if settings.require_query_approval:
        yield Event("query_pending", {
            "query": query, "purpose": purpose,
            "warnings": verdict.warnings + ast_verdict.warnings,
        })
        approved = await wait_for_approval(conversation_id, query)
        await audit(user_id, conversation_id, "query_approval",
                    {"query": query, "approved": approved})
        if not approved:
            yield "Kullanıcı bu sorguyu reddetti. Farklı bir yaklaşım öner veya kullanıcıya sor."
            return

    # 4) Sorgu sonucu cache — aynı konuşmada aynı SPL tekrar üretildiyse
    # Splunk'a gitmeden dön (Bölüm 11.3)
    cache = _get_query_cache()
    cached = cache.get(conversation_id, query)
    if cached is not None:
        await audit(user_id, conversation_id, "query_cache_hit",
                    {"query": query, "rows": cached.total_count})
        yield Event("query_progress", {"state": "CACHED",
                                        "message": "Aynı sorgu önceden çalışmış, cache'ten dönüyor"})
        final = cached
    else:
        final = None
        try:
            async for item in siem.run_query(query, timeout=settings.query_timeout_seconds):
                if isinstance(item, QueryProgress):
                    yield Event("query_progress", {"state": item.state, "message": item.message})
                else:
                    final = item
        except TimeoutError:
            yield "SORGU ZAMAN AŞIMI: zaman aralığını daralt veya stats ile özetle."
            return
        except Exception as e:
            await audit(user_id, conversation_id, "query_error", {"error": str(e)})
            yield f"SORGU HATASI: {e}"
            return

        if final is None:
            yield "SORGU HATASI: SIEM sonuç döndürmedi."
            return

        cache.put(conversation_id, query, final)
        await audit(user_id, conversation_id, "query_executed",
                    {"query": query, "rows": final.total_count})

    # 5) Boş sonuç politikası (Bölüm 8.1) + SESSİZ YANLIŞ-NEGATİF savunması.
    # 0 satır iki farklı şey olabilir: (a) ortamda gerçekten yok, (b) sorgu
    # bozuk (yanlış alan/filtre). Bunları ayırt etmeden 'tehdit yok' demek bir
    # güvenlik ürününde en tehlikeli çıktıdır. Kontrol sorgusuyla ayırt ediyoruz.
    if final.total_count == 0:
        empty_tracker["count"] += 1
        field_hint = _detect_field_name_mistakes(query)

        # Üst-küme kontrolü: aynı index+EventCode omurgasında veri var mı?
        control = _build_control_query(query)
        base_count: int | None = None
        if control is not None and siem.regex_guard(control).allowed:
            base_count = await _run_control_count(siem, control)
            await audit(user_id, conversation_id, "empty_result_control",
                        {"query": query, "control": control, "base_count": base_count})

        if base_count and base_count > 0:
            # ŞÜPHELİ boş — üst kümede olay VAR ama bu sorgu 0 döndü. FAIL-CLOSED:
            # 'tehdit yok' YASAK; model doğru alan/filtreyle tekrar denemeli.
            msg = (
                f"⚠️ SORGU DOĞRULANAMADI — 'tehdit yok' SONUCUNA VARMA. "
                f"Bu sorgu 0 satır döndürdü, AMA aynı index+EventCode omurgasında "
                f"{base_count} olay VAR (kontrol: `{control}`). Yani ortamda kayıt "
                "YOK değil — senin sorgun bu olaylarla EŞLEŞMEDİ. En olası sebep: "
                "yanlış ALAN ADI (eski WinEventLog vs XmlWinEventLog) ya da aşırı dar "
                "bir filtre/eşik. Doğru alanlarla tekrar dene. Bilinçli olarak dar "
                "filtrelediysen (belirli bir IP/kullanıcı) bunu kullanıcıya AÇIKÇA "
                "söyle; sessizce 'temiz' rapor verme."
            )
            if field_hint:
                msg += f"\n\nİPUCU: {field_hint}"
            else:
                msg += ("\n\nİPUCU: XmlWinEventLog alan adları — kullanıcı=`TargetUserName`, "
                        "kaynak IP=`IpAddress`, bilgisayar=`Computer`. `stats ... by` "
                        "alanlarını ve `where` eşiklerini gözden geçir.")
            yield msg
            return

        # GERÇEK boş (üst küme de 0, ya da kontrol kurulamadı): güvenle 'yok' denebilir.
        if empty_tracker["count"] >= 2:
            msg = ("Sorgu yine 0 satır döndürdü (ardışık ikinci boş sonuç) ve kontrol "
                   "sorgusu da üst-kümede olay bulamadı — bu GERÇEK bir 'kayıt yok'. "
                   "Yeni sorgu deneme; kullanıcıya durumu net açıkla.")
        else:
            msg = ("Sorgu 0 satır döndürdü. Kontrol sorgusu üst-kümede de olay bulamadı, "
                   "yani bu muhtemelen gerçek bir 'kayıt yok'. Yine de bir kez "
                   "doğrulayabilirsin (zaman aralığını genişlet / alternatif index); "
                   "o da boşsa kullanıcıya 'bu aralıkta kayıt yok' de.")
        if field_hint:
            msg += f"\n\nİPUCU: {field_hint}"
        yield msg
        return
    empty_tracker["count"] = 0

    # 6) Özetle + maskele + çerçevele
    summary = summarize_result(
        final,
        max_rows=settings.max_result_rows_to_llm,
        rare_cap=settings.rare_event_max_rows,
    )
    rows = summary.rows
    rare_rows = summary.rare_rows
    if masker:
        rows = masker.mask_rows(rows)
        rare_rows = masker.mask_rows(rare_rows)

    payload = frame_untrusted(rows, rare_rows=rare_rows, rare_reasons=summary.rare_reasons)
    meta = (f"Toplam {final.total_count} satır döndü"
            + (f", LLM'e ilk {len(rows)} satır + alan özeti gönderildi" if summary.truncated else "")
            + f". Alan dağılımı: {json.dumps(summary.stats, ensure_ascii=False)}")
    yield f"{meta}\n\n{payload}"


# ---------------------------------------------------------------------------
def lookup_mitre(technique_id: str) -> dict:
    """MITRE ATT&CK lokal lookup — repo'daki minimal JSON'dan (Bölüm 7.2)."""
    from app.llm.mitre import lookup
    return lookup(technique_id)


def _tool_result(tool_use_id: str, content: str, is_error: bool = False) -> dict:
    """Anthropic messages formatında geçerli bir tool_result bloğu üretir."""
    block = {"type": "tool_result", "tool_use_id": tool_use_id, "content": content}
    if is_error:
        block["is_error"] = True
    return block


def _has_tool_results(messages: list[dict]) -> bool:
    """Mesaj geçmişinde en az bir tool_result var mı? Smart re-synthesis
    kararı için — tool_use yaşanmadıysa fast cevap zaten yeterli."""
    for m in messages:
        c = m.get("content")
        if isinstance(c, list) and any(b.get("type") == "tool_result" for b in c):
            return True
    return False


def _to_content_blocks(response: LLMResponse) -> list[dict]:
    """LLMResponse'u Anthropic messages formatındaki content bloklarına çevirir.

    Boş text bloğu EKLENMEZ (API boş text'i reddeder); tool_use blokları
    id/name/input alanlarıyla aynen korunur.
    """
    blocks: list[dict] = []
    if response.text:
        blocks.append({"type": "text", "text": response.text})
    for tc in response.tool_calls:
        blocks.append({"type": "tool_use", "id": tc.id, "name": tc.name, "input": tc.arguments})
    return blocks
