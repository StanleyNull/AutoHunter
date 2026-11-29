"""任务级 LLM token 用量计数。

运行态走内存，便于看板实时刷新；同时写入 tasks.runtime_stats，
任务结束或进程重启后仍能看到累计消耗。
"""
from __future__ import annotations

import json
import sqlite3
from threading import Lock
from datetime import datetime
from time import time
from typing import Any

_LOCK = Lock()
_WRITE_LOCK = Lock()
_USAGE: dict[str, dict[str, Any]] = {}
_DIRTY: set[str] = set()
# 待落库的「按天增量」：{task_id: {day: {字段: 增量}}}
_DAILY_PENDING: dict[str, dict[str, dict[str, int]]] = {}


def _today() -> str:
    """本地日期 YYYY-MM-DD（用户看到的「今天」）。"""
    return datetime.now().strftime("%Y-%m-%d")


def _empty(model: str = "") -> dict[str, Any]:
    return {
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "cache_hit_tokens": 0,
        "cache_miss_tokens": 0,
        "requests": 0,
        "model": model,
        "updated_at": None,
    }


def _normalize(row: dict[str, Any] | None, model: str = "") -> dict[str, Any]:
    out = _empty(model)
    if not row:
        return out
    for key in (
        "prompt_tokens", "completion_tokens", "total_tokens",
        "cache_hit_tokens", "cache_miss_tokens", "requests",
    ):
        try:
            out[key] = max(0, int(row.get(key) or 0))
        except (TypeError, ValueError):
            pass
    if row.get("model"):
        out["model"] = str(row.get("model") or model)
    elif model:
        out["model"] = model
    out["updated_at"] = row.get("updated_at")
    return out


def record_usage(task_id: str | None, model: str, prompt_tokens: int = 0,
                 completion_tokens: int = 0, total_tokens: int = 0,
                 cache_hit_tokens: int = 0, cache_miss_tokens: int = 0) -> None:
    if not task_id:
        return
    prompt = max(0, int(prompt_tokens or 0))
    completion = max(0, int(completion_tokens or 0))
    total = max(0, int(total_tokens or 0)) or (prompt + completion)
    cache_hit = max(0, int(cache_hit_tokens or 0))
    cache_miss = max(0, int(cache_miss_tokens or 0))
    should_flush = False
    with _LOCK:
        row = _USAGE.setdefault(task_id, _empty(model))
        row["prompt_tokens"] += prompt
        row["completion_tokens"] += completion
        row["total_tokens"] += total
        row["cache_hit_tokens"] = row.get("cache_hit_tokens", 0) + cache_hit
        row["cache_miss_tokens"] = row.get("cache_miss_tokens", 0) + cache_miss
        row["requests"] += 1
        row["model"] = model
        row["updated_at"] = time()
        _DIRTY.add(task_id)
        # 按天增量（与总计数器分开攒，落库时才合并）
        day = _today()
        daily = _DAILY_PENDING.setdefault(task_id, {}).setdefault(day, {
            "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0,
            "cache_hit_tokens": 0, "cache_miss_tokens": 0, "requests": 0,
        })
        daily["prompt_tokens"] += prompt
        daily["completion_tokens"] += completion
        daily["total_tokens"] += total
        daily["cache_hit_tokens"] += cache_hit
        daily["cache_miss_tokens"] += cache_miss
        daily["requests"] += 1
        should_flush = row["requests"] % 5 == 0
    if should_flush:
        persist_usage(task_id)


def usage_snapshot(task_id: str | None, model: str = "",
                   persisted: dict[str, Any] | None = None) -> dict[str, Any]:
    if not task_id:
        return _empty(model)
    with _LOCK:
        if task_id in _USAGE:
            row = dict(_USAGE[task_id])
            if model and not row.get("model"):
                row["model"] = model
            return row
        if persisted and (
            persisted.get("requests") or persisted.get("total_tokens")
            or persisted.get("prompt_tokens")
        ):
            hydrated = _normalize(persisted, model)
            _USAGE[task_id] = dict(hydrated)
            return hydrated
    return _empty(model)


def persist_usage(task_id: str | None) -> None:
    """把内存用量合并进 tasks.runtime_stats。缺列时静默跳过。"""
    if not task_id:
        return
    with _LOCK:
        if task_id not in _DIRTY:
            return
        row = dict(_USAGE.get(task_id) or {})
        _DIRTY.discard(task_id)
    if not row or not (row.get("requests") or row.get("total_tokens")):
        return
    _write_runtime_stats(task_id, {"llm": _normalize(row, str(row.get("model") or ""))})
    _flush_daily(task_id)


def _flush_daily(task_id: str) -> None:
    """把攒下的按天增量合并进 usage_daily（upsert：存在则累加）。"""
    with _LOCK:
        pending = _DAILY_PENDING.get(task_id) or {}
        if not pending:
            return
        _DAILY_PENDING[task_id] = {}
    conn = None
    try:
        from app.db.session import DB_PATH  # noqa: WPS433  延迟导入，避免循环依赖
        conn = sqlite3.connect(str(DB_PATH), timeout=10)
        cur = conn.cursor()
        for day, delta in pending.items():
            cur.execute(
                """
                INSERT INTO usage_daily
                    (task_id, day, prompt_tokens, completion_tokens, total_tokens,
                     cache_hit_tokens, cache_miss_tokens, requests, updated_at)
                VALUES (?,?,?,?,?,?,?,?,?)
                ON CONFLICT(task_id, day) DO UPDATE SET
                    prompt_tokens = prompt_tokens + excluded.prompt_tokens,
                    completion_tokens = completion_tokens + excluded.completion_tokens,
                    total_tokens = total_tokens + excluded.total_tokens,
                    cache_hit_tokens = cache_hit_tokens + excluded.cache_hit_tokens,
                    cache_miss_tokens = cache_miss_tokens + excluded.cache_miss_tokens,
                    requests = requests + excluded.requests,
                    updated_at = excluded.updated_at
                """,
                (task_id, day, delta["prompt_tokens"], delta["completion_tokens"],
                 delta["total_tokens"], delta["cache_hit_tokens"], delta["cache_miss_tokens"],
                 delta["requests"], _now_text()),
            )
        conn.commit()
    except Exception:
        # 表还没建好/被锁：把增量还回去，下次再试，绝不丢账
        with _LOCK:
            back = _DAILY_PENDING.setdefault(task_id, {})
            for day, delta in pending.items():
                tgt = back.setdefault(day, {k: 0 for k in delta})
                for k, v in delta.items():
                    tgt[k] = tgt.get(k, 0) + v
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _now_text() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def persist_dirty_usage() -> None:
    with _LOCK:
        ids = list(_DIRTY)
    for task_id in ids:
        persist_usage(task_id)


def _write_runtime_stats(task_id: str, patch: dict[str, Any]) -> None:
    try:
        from app.db.session import DB_PATH
    except Exception:
        return
    with _WRITE_LOCK:
        try:
            con = sqlite3.connect(DB_PATH, timeout=5)
            try:
                cols = {r[1] for r in con.execute("PRAGMA table_info(tasks)")}
                if "runtime_stats" not in cols:
                    return
                raw = con.execute(
                    "SELECT runtime_stats FROM tasks WHERE id = ?", (task_id,)
                ).fetchone()
                if not raw:
                    return
                current: dict[str, Any] = {}
                if raw[0]:
                    try:
                        current = json.loads(raw[0]) if isinstance(raw[0], str) else dict(raw[0] or {})
                    except (TypeError, ValueError, json.JSONDecodeError):
                        current = {}
                current.update(patch)
                con.execute(
                    "UPDATE tasks SET runtime_stats = ? WHERE id = ?",
                    (json.dumps(current, ensure_ascii=False), task_id),
                )
                con.commit()
            finally:
                con.close()
        except Exception:
            return
