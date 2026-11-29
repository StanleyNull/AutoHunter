"""用量统计接口：按天汇总 LLM token 消耗。"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import UsageDaily
from app.db.session import get_session

router = APIRouter(prefix="/api/usage", tags=["usage"])


@router.get("/daily")
async def daily_usage(
    days: int = Query(30, ge=1, le=365, description="最近多少天"),
    task_id: Optional[str] = Query(None, description="只看某个任务；留空=全部任务合计"),
    session: AsyncSession = Depends(get_session),
):
    """按天返回 token 用量（缺数据的日期补 0，便于前端直接画图）。"""
    from datetime import date, timedelta

    q = select(
        UsageDaily.day,
        func.sum(UsageDaily.prompt_tokens),
        func.sum(UsageDaily.completion_tokens),
        func.sum(UsageDaily.total_tokens),
        func.sum(UsageDaily.cache_hit_tokens),
        func.sum(UsageDaily.cache_miss_tokens),
        func.sum(UsageDaily.requests),
    ).group_by(UsageDaily.day).order_by(UsageDaily.day)
    if task_id:
        q = q.where(UsageDaily.task_id == task_id)
    rows = (await session.execute(q)).all()
    by_day = {
        r[0]: {
            "prompt_tokens": int(r[1] or 0),
            "completion_tokens": int(r[2] or 0),
            "total_tokens": int(r[3] or 0),
            "cache_hit_tokens": int(r[4] or 0),
            "cache_miss_tokens": int(r[5] or 0),
            "requests": int(r[6] or 0),
        }
        for r in rows
    }
    today = date.today()
    out = []
    for i in range(days - 1, -1, -1):
        d = (today - timedelta(days=i)).isoformat()
        item = by_day.get(d) or {
            "prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0,
            "cache_hit_tokens": 0, "cache_miss_tokens": 0, "requests": 0,
        }
        out.append({"day": d, **item})
    return {
        "days": out,
        "total_tokens": sum(x["total_tokens"] for x in out),
        "requests": sum(x["requests"] for x in out),
        "peak_day": max(out, key=lambda x: x["total_tokens"])["day"] if out else "",
    }
