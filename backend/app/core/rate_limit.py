"""Kullanıcı başına günlük soru sayacı (v3 Bölüm 11.3).

Basit in-memory sayaç — process restart'ında sıfırlanır (yatay ölçekte
Postgres'te `daily_usage` tablosuna geçer). Aşımda `TooManyRequests` fırlatır;
endpoint bunu 429'a çevirir.

`per_user_daily_question_limit = 0` → limit uygulanmaz (dev varsayılan).
"""
from dataclasses import dataclass, field
from datetime import date

from app.config import settings


class TooManyRequests(Exception):
    """Kullanıcı günlük soru limitini aştı."""


@dataclass
class _UserUsage:
    day: date
    count: int = 0


class RateLimiter:
    def __init__(self, daily_limit: int | None = None):
        self.daily_limit = daily_limit if daily_limit is not None \
                           else settings.per_user_daily_question_limit
        self._store: dict[str, _UserUsage] = {}

    def check_and_increment(self, user_id: str) -> tuple[int, int]:
        """Kullanıcının bugün için sayacını 1 artırır ve (used, limit) döner.
        Aşımda `TooManyRequests` fırlatır."""
        # 0 → limit yok
        if self.daily_limit == 0:
            return (0, 0)

        today = date.today()
        usage = self._store.get(user_id)
        if usage is None or usage.day != today:
            usage = _UserUsage(day=today, count=0)
            self._store[user_id] = usage

        if usage.count >= self.daily_limit:
            raise TooManyRequests(
                f"Günlük soru limiti aşıldı ({usage.count}/{self.daily_limit}). "
                "Yarın tekrar dene."
            )

        usage.count += 1
        return (usage.count, self.daily_limit)

    def current(self, user_id: str) -> int:
        usage = self._store.get(user_id)
        if usage is None or usage.day != date.today():
            return 0
        return usage.count

    def reset(self) -> None:
        self._store.clear()


_limiter = RateLimiter()


def get_limiter() -> RateLimiter:
    return _limiter
