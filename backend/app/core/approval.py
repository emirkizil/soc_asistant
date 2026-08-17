"""Human-in-the-loop onay mekanizması (v3 Bölüm 8).

Basit bir asyncio bekleyicisi: orchestrator `wait_for_approval` ile durur,
frontend onay/red kararını `/api/approve` endpoint'ine POST eder, endpoint
`resolve_approval` çağırır ve bekleyen future çözülür. Zaman aşımında (5 dk)
sorgu reddedilmiş sayılır (Bölüm 11.4 hata matrisi).
"""
import asyncio

_pending: dict[str, asyncio.Future] = {}


async def wait_for_approval(conversation_id: str, query: str, timeout: int = 300) -> bool:
    fut: asyncio.Future = asyncio.get_event_loop().create_future()
    _pending[conversation_id] = fut
    try:
        return await asyncio.wait_for(fut, timeout=timeout)
    except asyncio.TimeoutError:
        return False
    finally:
        _pending.pop(conversation_id, None)


def resolve_approval(conversation_id: str, approved: bool) -> None:
    fut = _pending.get(conversation_id)
    if fut and not fut.done():
        fut.set_result(approved)
