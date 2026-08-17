"""Konuşma-scope'lu SPL sonuç cache (v3 Bölüm 11.3).

Amaç: agentic döngüde model aynı SPL'i (belki hafızası bulanıklaştığı için ya
da takip sorusunda) tekrar üretirse Splunk'a yeniden gitme; önceki sonucu
döndür. Basit LRU + TTL; process-local (yatay ölçekte Redis'e taşınacak).

Anahtar: `(conversation_id, sha256(normalize_spl))`. Normalizasyon
`SPLGuard._cache_key` ile aynı mantık — boşluk + büyük/küçük harf duyarsız.
"""
import hashlib
import time
from collections import OrderedDict
from dataclasses import dataclass

from app.config import settings
from app.siem.base import QueryResult


def _normalize_key(conversation_id: str, spl: str) -> str:
    normalized = " ".join(spl.lower().split())
    return f"{conversation_id}::{hashlib.sha256(normalized.encode()).hexdigest()}"


@dataclass
class _Entry:
    ts: float
    result: QueryResult


class QueryResultCache:
    """LRU + TTL. Konuşma başına `max_per_conversation` giriş tavanı."""

    def __init__(self, ttl_seconds: int | None = None,
                 max_per_conversation: int | None = None):
        self.ttl = ttl_seconds if ttl_seconds is not None \
                   else settings.query_result_cache_ttl_seconds
        self.max = max_per_conversation if max_per_conversation is not None \
                   else settings.query_result_cache_max_per_conversation
        self._store: OrderedDict[str, _Entry] = OrderedDict()
        # Konuşma başına anahtar sayısı (tavan enforcement için)
        self._per_conv: dict[str, list[str]] = {}

    def get(self, conversation_id: str, spl: str) -> QueryResult | None:
        key = _normalize_key(conversation_id, spl)
        entry = self._store.get(key)
        if entry is None:
            return None
        if time.time() - entry.ts > self.ttl:
            self._evict(key)
            return None
        # LRU: recent → sona taşı
        self._store.move_to_end(key)
        return entry.result

    def put(self, conversation_id: str, spl: str, result: QueryResult) -> None:
        key = _normalize_key(conversation_id, spl)
        if key in self._store:
            self._store.move_to_end(key)
            self._store[key] = _Entry(ts=time.time(), result=result)
            return
        self._store[key] = _Entry(ts=time.time(), result=result)
        self._per_conv.setdefault(conversation_id, []).append(key)
        # Konuşma tavanı — en eski girişten atmaya başla
        while len(self._per_conv[conversation_id]) > self.max:
            oldest = self._per_conv[conversation_id].pop(0)
            self._store.pop(oldest, None)

    def _evict(self, key: str) -> None:
        entry = self._store.pop(key, None)
        if entry is None:
            return
        for conv, keys in self._per_conv.items():
            if key in keys:
                keys.remove(key)
                break

    def clear(self) -> None:
        self._store.clear()
        self._per_conv.clear()

    def size(self) -> int:
        return len(self._store)


# Process-local singleton
_cache = QueryResultCache()


def get_cache() -> QueryResultCache:
    return _cache
