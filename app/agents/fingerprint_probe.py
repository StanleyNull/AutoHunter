"""通杀前的本地指纹。只请求已采纳漏洞的原站，不消耗测绘额度。"""
from __future__ import annotations

import codecs
import re
from urllib.parse import urljoin, urlparse

import httpx

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_MARK_RE = re.compile(
    r"(?:copyright|powered by|技术支持|版权所有)[^<\n]{0,60}",
    re.I,
)
_ICON_RE = re.compile(
    r"""<link[^>]+rel=["'][^"']*icon[^"']*["'][^>]*>""",
    re.I,
)
_HREF_RE = re.compile(r"""href=["']([^"']+)["']""", re.I)
_MAX_PAGE = 200_000
_MAX_ICON = 1_000_000


def fofa_icon_hash(content: bytes) -> int:
    """FOFA icon_hash：对 favicon 做带换行的 base64，再取有符号 MurmurHash3。"""
    return _murmurhash3_32(codecs.encode(content, "base64"))


def _murmurhash3_32(data: bytes, seed: int = 0) -> int:
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    h = seed & 0xFFFFFFFF
    length = len(data)
    nblocks = length // 4
    for i in range(nblocks):
        k = int.from_bytes(data[i * 4:i * 4 + 4], "little")
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xFFFFFFFF
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[nblocks * 4:]
    k = 0
    if len(tail) >= 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if tail:
        k ^= tail[0]
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    if h & 0x80000000:
        h -= 0x100000000
    return h


def _title(html: str) -> str:
    match = _TITLE_RE.search(html or "")
    if not match:
        return ""
    return re.sub(r"\s+", " ", match.group(1)).strip()[:120]


def _marks(html: str) -> list[str]:
    found = []
    for match in _MARK_RE.finditer(html or ""):
        text = re.sub(r"\s+", " ", match.group(0)).strip()
        if text and text not in found:
            found.append(text[:80])
        if len(found) >= 3:
            break
    return found


def _cookie_names(headers: httpx.Headers) -> list[str]:
    names = []
    for raw in headers.get_list("set-cookie"):
        name = raw.split("=", 1)[0].strip()
        if name and name not in names:
            names.append(name[:40])
        if len(names) >= 4:
            break
    return names


def _icon_url(page_url: str, html: str) -> str:
    for tag in _ICON_RE.findall(html or ""):
        href = _HREF_RE.search(tag)
        if href:
            return urljoin(page_url, href.group(1))
    return urljoin(page_url, "/favicon.ico")


def probe_target(url: str, timeout: float = 8.0) -> dict:
    """读取原站标题、版权串、Cookie 名和 favicon hash。失败时返回 ok=false，不抛异常。"""
    raw = str(url or "").strip()
    parsed = urlparse(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return {"ok": False, "error": "原站 URL 不可用"}
    from app.tools.netguard import LOOPBACK_BLOCK_ERROR, is_loopback_target
    if is_loopback_target(raw):
        return {"ok": False, "error": LOOPBACK_BLOCK_ERROR}
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            page = client.get(raw)
            if is_loopback_target(str(page.url)):
                return {"ok": False, "error": LOOPBACK_BLOCK_ERROR}
            html = page.text[:_MAX_PAGE]
            icon_hash = None
            try:
                icon_url = _icon_url(str(page.url), html)
                if is_loopback_target(icon_url):
                    raise RuntimeError("favicon points at loopback")
                icon = client.get(icon_url)
                if is_loopback_target(str(icon.url)):
                    raise RuntimeError("favicon redirected to loopback")
                body = icon.content[:_MAX_ICON]
                if icon.status_code == 200 and body and "text/html" not in icon.headers.get("content-type", ""):
                    icon_hash = fofa_icon_hash(body)
            except Exception:
                icon_hash = None
    except Exception as exc:
        return {"ok": False, "error": f"原站指纹读取失败: {type(exc).__name__}"}
    return {
        "ok": True,
        "final_url": str(page.url),
        "title": _title(html),
        "marks": _marks(html),
        "cookies": _cookie_names(page.headers),
        "icon_hash": icon_hash,
    }


def format_probe(probe: dict) -> str:
    if not probe.get("ok"):
        return f"# 本地指纹\n不可用：{probe.get('error') or '未知'}。仍须先用 count_only 验测绘语句。\n"
    lines = ["# 本地指纹（0 次测绘，来自原站公开页）"]
    if probe.get("title"):
        lines.append(f"- title：{probe['title']}")
    if probe.get("icon_hash") is not None:
        lines.append(f'- icon_hash："{probe["icon_hash"]}"')
    if probe.get("marks"):
        lines.append("- 页面特征：" + " | ".join(probe["marks"]))
    if probe.get("cookies"):
        lines.append("- Cookie 名：" + ", ".join(probe["cookies"]))
    lines.append("查询优先级：icon_hash > 证书或主体特征 > 独特 title > 较长的版权/产品串。")
    return "\n".join(lines) + "\n"
