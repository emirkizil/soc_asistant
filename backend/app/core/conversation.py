"""Konuşma durumu yönetimi + context pruning (v3 Bölüm 8.2).

KRİTİK API KURALI: Anthropic messages formatında her `tool_use` bloğunun
eşleşen bir `tool_result`'ı olmak zorundadır — geçmişten mesaj SİLERSEN API
hata verir. Doğru teknik, mesajları silmek değil, eski tool result'ların
İÇERİĞİNİ YERİNDE küçültmektir (in-place body truncation): mesaj iskeleti
(tool_use/tool_result eşleşmesi) korunur, sadece content küçülür.

Budanmışlık işareti `PRUNED_PREFIX` metin öneki ile taşınır — tool_result
bloğuna ekstra anahtar ("_pruned" gibi) EKLENMEZ, çünkü API bilinmeyen
alanları reddeder. Önek aynı zamanda idempotency sağlar: zaten budanmış bir
blok ikinci geçişte tekrar budanmaz.
"""
PRUNED_PREFIX = "[budandı]"
SUMMARY_MAX_CHARS = 300


def prune_old_tool_results(messages: list[dict], keep_last: int = 2) -> list[dict]:
    """Son `keep_last` tool-result adımı hariç tüm tool result içeriklerini
    tek satırlık özete indirger. Mesaj yapısı (tool_use/tool_result eşleşmesi,
    mesaj sayısı, blok sayısı, tool_use_id'ler) aynen korunur."""
    tr_indexes = [
        i for i, m in enumerate(messages)
        if m["role"] == "user" and isinstance(m["content"], list)
        and any(b.get("type") == "tool_result" for b in m["content"])
    ]
    prune_targets = tr_indexes[:-keep_last] if keep_last else tr_indexes
    for i in prune_targets:
        for block in messages[i]["content"]:
            if block.get("type") == "tool_result":
                block["content"] = _one_line_summary(block.get("content", ""))
    return messages


def _one_line_summary(content) -> str:
    """Tool result gövdesini tek satıra indirger.

    Uygulamada tool result üretilirken başa eklenen meta satırı (Bölüm 8'deki
    `meta`: "Toplam N satır döndü...") zaten özet bilgiyi taşır — ilk satırı
    al, gerisini at. İçerik blok listesi ise ilk text bloğu kullanılır.
    """
    if isinstance(content, list):    # content block listesi gelirse
        texts = [b.get("text", "") for b in content if b.get("type") == "text"]
        content = texts[0] if texts else ""
    text = str(content)
    if text.startswith(PRUNED_PREFIX):   # idempotent: tekrar budama
        return text
    first_line = text.split("\n", 1)[0]
    return f"{PRUNED_PREFIX} {first_line[:SUMMARY_MAX_CHARS]}"
