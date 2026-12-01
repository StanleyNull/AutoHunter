"""通杀 Hunter Agent：审核 accepted 一个洞后，分析该系统能否「一打一片」。

流程（对应用户需求）：
  收到一个已采纳的 Finding → 认系统指纹 → FOFA 圈定同款系统+统计规模
  → 实打 1 个同款站点验证 → 判定是否可通杀 → 产出 KillsweepResult。

同步执行（内部 LLM/FOFA/工具均阻塞），由 orchestrator 在线程池里调用。
任何异常都降级返回，不阻断主循环。
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from typing import Any, Callable, Optional

from app.agents.fingerprint_probe import format_probe, probe_target
from app.agents.history import compact_messages
from app.agents.prompts import is_enterprise_src, killsweep_system_prompt
from app.llm.client import LLMClient
from app.tools.executor import ToolExecutor
from app.tools.schemas import KILLSWEEP_TOOL_SCHEMAS

# 通杀分析只做产品指纹、测绘圈定、抽样验证，必须有限轮数，避免模型递归空转。
_MAX_ROUNDS = int(os.environ.get("KILLSWEEP_MAX_ROUNDS", "30"))  # 多验证几个同款站点，给足轮数
_SEARCH_BUDGET = 8  # 一次通杀最多打这么多次测绘，先计数再取样
# 叠加到查询上、把统计限定在教育行业的条件（按当前引擎官网语法原样发送）
_EDU_FILTER = '(domain=".edu.cn" || cert="edu" || org="edu")'


def _normalize_host(url_or_host: str) -> str:
    from app.urlnorm import normalize_host as _norm
    try:
        return _norm(url_or_host)
    except Exception:
        return (url_or_host or "").lower().strip("/")


def _safe_int(value: Any, default: int = 0) -> int:
    """模型常把规模写成「很多」或带逗号的字符串，不能因此让 submit 抛掉整轮结论。"""
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip().replace(",", "")
    if not text:
        return default
    try:
        return int(float(text))
    except (TypeError, ValueError):
        return default


def _affected_row_key(host: str, vuln_title: str, vuln_type: str) -> str:
    raw = f"killsweep|{host}|{(vuln_type or '').lower()}|{vuln_title or ''}"
    return hashlib.md5(raw.encode()).hexdigest()


def _normalize_affected_table(rows: Any, vuln_type: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not isinstance(rows, list):
        return out
    seen: set[str] = set()
    for row in rows[:50]:
        if not isinstance(row, dict):
            continue
        url = str(row.get("url") or row.get("host") or "").strip()
        host = _normalize_host(str(row.get("host") or url))
        if not host:
            continue
        vuln_title = str(row.get("vuln_title") or "").strip() or f"{host} - 通杀漏洞"
        key = _affected_row_key(host, vuln_title, vuln_type)
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "school": str(row.get("school") or "待确认")[:120],
            "url": url if "://" in url else f"http://{host}",
            "host": host,
            "title": str(row.get("title") or "")[:200],
            "vuln_type": vuln_type,
            "vuln_title": vuln_title[:300],
            "status": row.get("status") if row.get("status") in ("verified", "candidate") else "candidate",
            "evidence": str(row.get("evidence") or "")[:1000],
            "dedup_key": key,
        })
    return out


def _engine_search_sync(engine_name: str, key: str, query: str, edu_only: bool = False,
                        size: int = 20, base_url: str | None = None,
                        task_id: str = "", count_only: bool = False,
                        full: bool = False, calls_used: int | None = None) -> dict[str, Any]:
    """同步测绘查询（走任务选定引擎），返回 {size, sample:[{host,title,org}], query, engine}。

    查询按该引擎官网语法原样发送。count_only 只取 1 条用来验证语法和命中量。
    full 只对 FOFA 生效，通杀用来覆盖全量库而不是最近一年。
    """
    from app.engines.sync import engine_display_name, engine_search_sync, result_rows_to_dicts

    disp = engine_display_name(engine_name)
    if calls_used is not None and calls_used >= _SEARCH_BUDGET:
        return {"size": 0, "sample": [], "query": query, "engine": engine_name,
                "error": f"通杀测绘已达 {_SEARCH_BUDGET} 次上限，停止继续查询"}
    if not key:
        return {"size": 0, "sample": [], "query": query, "engine": engine_name,
                "error": f"缺少 {disp} key"}
    q = f"{query} && {_EDU_FILTER}" if edu_only else query
    page_size = 1 if count_only else size
    try:
        res = engine_search_sync(
            engine_name, key, q,
            page=1, page_size=page_size, base_url=base_url or None,
            full=full,
        )
        from app.engines.meter import record_engine_search
        record_engine_search(task_id, "killsweep", q, engine_name)
    except Exception as e:
        return {"size": 0, "sample": [], "query": q, "engine": engine_name,
                "error": f"{disp} 调用失败: {e}"}
    sample = []
    if not count_only:
        for r in result_rows_to_dicts(res, limit=size):
            sample.append({"host": r.get("host", ""), "title": r.get("title", ""), "org": r.get("org", "")})
    return {
        "size": res.size, "sample": sample, "query": q, "engine": engine_name,
        "count_only": count_only, "full": bool(full and engine_name == "fofa"),
    }


class KillsweepResult:
    def __init__(self, data: dict):
        self.data = data

    def model_dump(self, mode: str = "json") -> dict:
        return self.data


class KillsweepHunter:
    def __init__(
        self,
        finding: dict,
        fofa_key: str,
        llm: Optional[LLMClient] = None,
        on_event: Optional[Callable[[str, dict], None]] = None,
        src_type: str = "edusrc",
        cancel_event: Optional[threading.Event] = None,
        fofa_base_url: str = "",
        engine: str = "fofa",
        task_id: str = "",
    ):
        self.finding = finding
        self.task_id = task_id or str(finding.get("task_id") or "")
        # 测绘引擎：通杀圈定/统计走任务选定引擎（FOFA / Quake / Hunter / …），
        # key/base_url 为该引擎凭证，由编排层按 resolve_engine_config 注入。
        self.engine = engine or "fofa"
        self.fofa_key = fofa_key
        self.fofa_base_url = fofa_base_url
        self.llm = llm or LLMClient()
        self.cancel_event = cancel_event or threading.Event()
        self.executor = ToolExecutor(f"killsweep_{finding.get('target_url','x')}", cancel_event=self.cancel_event)
        self.on_event = on_event or (lambda kind, data: None)
        self._result: Optional[dict] = None
        self.src_type = src_type
        self._search_calls = 0
        self._probe: dict = {"ok": False, "error": "尚未读取原站"}

    def _emit(self, kind: str, **data: Any) -> None:
        self.on_event(kind, data)

    def _brief(self) -> str:
        f = self.finding
        unit_label = "企业/系统归属" if is_enterprise_src(self.src_type) else "归属"
        return (
            f"# 待分析的已采纳漏洞\n"
            f"- 标题：{f.get('title','')}\n"
            f"- 漏洞类型：{f.get('vuln_type','')}\n"
            f"- 目标 URL：{f.get('target_url','')}\n"
            f"- {unit_label}：{f.get('owner','')}\n"
            f"- 描述：{(f.get('description') or '')[:600]}\n"
            f"- PoC：{(f.get('poc') or '')[:500]}\n"
            f"- 原始响应(片段)：{(f.get('raw_response') or '')[:800]}\n\n"
            f"测绘引擎：{self._engine_label()}。fofa_search 只打这个引擎。\n"
            f"{format_probe(self._probe)}\n"
            f"请分析这套系统能否通杀。先用本地指纹写语句，count_only 验过再取样，然后实打验证几个（2~4 个）可达同款站点，最后调 submit_killsweep。"
        )

    def _engine_label(self) -> str:
        from app.engines.sync import engine_display_name
        return engine_display_name(self.engine)

    def run(self) -> KillsweepResult:
        title = self.finding.get("title", "")
        label = self._engine_label()
        self._emit(
            "killsweep_start",
            title=title,
            engine=self.engine,
            message=f"通杀启动（{label}）：{title}",
        )
        self._probe = probe_target(str(self.finding.get("target_url") or ""))
        self._emit("killsweep_probe", ok=bool(self._probe.get("ok")), title=self._probe.get("title") or "")
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": killsweep_system_prompt(self.src_type)},
            {"role": "user", "content": self._brief()},
        ]
        rounds = 0
        while _MAX_ROUNDS <= 0 or rounds < _MAX_ROUNDS:
            if self.cancel_event.is_set():
                self.executor.cancel_running()
                return KillsweepResult({"error": "通杀分析已被取消"})
            rounds += 1
            # 最后一轮只允许交结论。否则模型会把轮数耗在重复测绘上，最后报「未给出结论」。
            closing = _MAX_ROUNDS > 0 and rounds >= _MAX_ROUNDS
            if closing:
                messages.append({
                    "role": "user",
                    "content": (
                        "轮数已到上限。不要再调用 fofa_search、http_request、run_shell。"
                        "现在立刻调用 submit_killsweep。"
                        "同款没圈到、站点不可达或证据不足时，is_killsweep=false，confidence=uncertain，notes 写明原因。"
                    ),
                })
            tool_choice: Any = (
                {"type": "function", "function": {"name": "submit_killsweep"}}
                if closing else "auto"
            )
            try:
                send_messages = compact_messages(messages, rounds)
                msg = self.llm.chat(send_messages, tools=KILLSWEEP_TOOL_SCHEMAS, tool_choice=tool_choice)
            except Exception as e:
                self._emit("killsweep_error", error=str(e))
                return KillsweepResult({"error": f"LLM 调用失败: {e}"})

            tool_calls = getattr(msg, "tool_calls", None)
            am: dict[str, Any] = {"role": "assistant", "content": msg.content or ""}
            if tool_calls:
                am["tool_calls"] = [
                    {"id": tc.id, "type": "function",
                     "function": {"name": tc.function.name, "arguments": tc.function.arguments}}
                    for tc in tool_calls
                ]
            messages.append(am)

            if not tool_calls:
                messages.append({"role": "user", "content": "请继续，或调用 submit_killsweep 给出结论。"})
                continue

            for tc in tool_calls:
                if self.cancel_event.is_set():
                    self.executor.cancel_running()
                    return KillsweepResult({"error": "通杀分析已被取消"})
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}
                # 工具执行异常也要落一条 tool 响应：保证 assistant.tool_calls ↔ tool 配对完整，
                # 且异常不冒泡打断整个通杀 agent（与 worker 一致的续跑健壮性）。
                try:
                    result = self._dispatch(tc.function.name, args)
                except Exception as e:
                    result = {"ok": False, "error": f"工具执行异常: {type(e).__name__}: {e}"}
                    self._emit("killsweep_error", error=str(e))
                messages.append({"role": "tool", "tool_call_id": tc.id,
                                 "content": json.dumps(result, ensure_ascii=False),
                                 "_round": rounds, "_tool": tc.function.name})

            if self._result is not None:
                break

        if self._result is not None:
            return KillsweepResult(self._result)
        return KillsweepResult({"error": f"未在 {_MAX_ROUNDS} 轮内给出结论"})

    def _dispatch(self, name: str, args: dict) -> dict:
        if self.cancel_event.is_set():
            return {"ok": False, "cancelled": True, "error": "通杀分析已被取消"}
        if name == "fofa_search":
            q = args.get("query", "")
            edu = bool(args.get("edu_only", False))
            self._emit("killsweep_fofa", query=q, edu_only=edu, engine=self.engine,
                       count_only=bool(args.get("count_only")))
            result = _engine_search_sync(
                self.engine, self.fofa_key, q,
                edu_only=edu, base_url=self.fofa_base_url,
                task_id=self.task_id, count_only=bool(args.get("count_only")),
                full=self.engine == "fofa", calls_used=self._search_calls,
            )
            if "error" not in result or "上限" not in str(result.get("error") or ""):
                self._search_calls += 1
            return result
        if name == "http_request":
            url = args.get("url")
            if not url:
                return {"ok": False, "error": "http_request 缺少 url"}
            self._emit("killsweep_http", url=args.get("url"))
            return self.executor.http_request(
                url=url, method=args.get("method", "GET"),
                headers=args.get("headers"), data=args.get("data"),
                json_body=args.get("json_body"), files=args.get("files"),
                follow_redirects=args.get("follow_redirects", False),
                confirm_destructive=args.get("confirm_destructive", False),
                confirm_reason=args.get("confirm_reason") or "",
            )
        if name == "run_shell":
            command = args.get("command")
            if not command:
                return {"ok": False, "error": "run_shell 缺少 command"}
            self._emit("killsweep_shell", command=args.get("command", "")[:160])
            return self.executor.run_shell(
                command, timeout=args.get("timeout"),
                confirm_destructive=args.get("confirm_destructive", False),
                confirm_reason=args.get("confirm_reason") or "",
            )
        if name == "submit_killsweep":
            self._result = {
                "is_generic_product": bool(args.get("is_generic_product", False)),
                "product_name": args.get("product_name", ""),
                "is_killsweep": bool(args.get("is_killsweep", False)),
                "confidence": args.get("confidence", "uncertain"),
                "fofa_query": args.get("fofa_query", ""),
                "fingerprint": args.get("fingerprint", ""),
                "asset_count": _safe_int(args.get("asset_count", 0)),
                "edu_count": _safe_int(args.get("edu_count", 0)),
                "verified_url": args.get("verified_url", ""),
                "verified": bool(args.get("verified", False)),
                "affected_table": _normalize_affected_table(args.get("affected_table", []), self.finding.get("vuln_type", "")),
                "notes": args.get("notes", ""),
            }
            self._emit("killsweep_done", is_killsweep=self._result["is_killsweep"],
                       product=self._result["product_name"], count=self._result["asset_count"])
            return {"ok": True, "message": "已记录通杀分析结论。"}
        return {"ok": False, "error": f"未知工具: {name}"}


def product_key(product_name: str, fofa_query: str = "", fingerprint: str = "") -> str:
    """产品指纹去重键：同款系统只分析一次，不按漏洞类型重复分析。"""
    raw = product_name or fofa_query or fingerprint or "unknown"
    name = "".join(ch.lower() for ch in raw if ch.isalnum() or '\u4e00' <= ch <= '\u9fff')
    return name[:120] or "unknown"
