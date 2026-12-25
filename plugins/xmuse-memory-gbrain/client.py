"""Minimal stdlib Streamable HTTP MCP client for `gbrain serve --http`."""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from typing import Any

SAFE_SLUG_RE = re.compile(r"[^a-zA-Z0-9._-]+")
DEFAULT_PREFETCH_TIMEOUT_S = 8.0
DEFAULT_WRITE_TIMEOUT_S = 10.0


@dataclass(frozen=True)
class GBrainHit:
    slug: str
    title: str
    snippet: str
    score: float
    source_id: str = "default"

    def to_dict(self) -> dict[str, Any]:
        return {
            "slug": self.slug,
            "title": self.title,
            "snippet": self.snippet,
            "score": self.score,
            "source_id": self.source_id,
        }


def _safe_segment(value: str) -> str:
    cleaned = SAFE_SLUG_RE.sub("-", (value or "default").strip()).strip("-.")
    return (cleaned or "default")[:64]


def _parse_mcp_body(raw_body: bytes, content_type: str) -> dict[str, Any]:
    text = raw_body.decode("utf-8", errors="replace").strip()
    if not text:
        return {}
    if "text/event-stream" in content_type.lower() or text.startswith("event:") or text.startswith("data:"):
        last_payload: dict[str, Any] = {}
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped.startswith("data:"):
                continue
            data_str = stripped[5:].strip()
            if not data_str or data_str == "[DONE]":
                continue
            try:
                parsed = json.loads(data_str)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                last_payload = parsed
        return last_payload
    parsed = json.loads(text)
    return parsed if isinstance(parsed, dict) else {}


def _extract_tool_payload(rpc_response: dict[str, Any]) -> Any:
    if "error" in rpc_response and rpc_response["error"]:
        raise RuntimeError(f"GBrain MCP error: {rpc_response['error']}")
    result = rpc_response.get("result")
    if not isinstance(result, dict):
        return result
    if result.get("isError"):
        raise RuntimeError(f"GBrain tool returned error: {result}")
    if "structuredContent" in result and result["structuredContent"] is not None:
        return result["structuredContent"]
    content = result.get("content")
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                text = str(item.get("text", "")).strip()
                if not text:
                    continue
                try:
                    return json.loads(text)
                except json.JSONDecodeError:
                    return {"text": text}
    return result


class GBrainHttpClient:
    """Thread-safe HTTP client speaking Streamable HTTP MCP to `gbrain serve --http`."""

    def __init__(self, base_url: str, *, token: str = "") -> None:
        self._base_url = base_url.rstrip("/")
        self._token = token.strip()

    @property
    def base_url(self) -> str:
        return self._base_url

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "X-Gbrain-Agent-Label": "xmuse-memory-gbrain",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def call_tool(self, tool_name: str, arguments: dict[str, Any], *, timeout_s: float) -> Any:
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": f"xmuse-{uuid.uuid4().hex[:12]}",
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            },
            ensure_ascii=False,
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self._base_url}/mcp",
            data=body,
            headers=self._headers(),
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read()
            ctype = resp.headers.get("Content-Type", "")
        return _extract_tool_payload(_parse_mcp_body(raw, ctype))

    def health(self, *, timeout_s: float = 3.0) -> dict[str, Any]:
        req = urllib.request.Request(f"{self._base_url}/health", method="GET")
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read()
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {"status": "ok"}

    def search(
        self,
        query: str,
        *,
        limit: int = 8,
        timeout_s: float = DEFAULT_PREFETCH_TIMEOUT_S,
        slug_prefix: str = "",
    ) -> list[GBrainHit]:
        fetch_limit = min(50, limit * 3) if slug_prefix else limit
        payload = self.call_tool(
            "search",
            {"query": query, "match": "hybrid", "limit": fetch_limit},
            timeout_s=timeout_s,
        )
        if isinstance(payload, list):
            rows = payload
        elif isinstance(payload, dict) and isinstance(payload.get("results"), list):
            rows = payload["results"]
        else:
            rows = []

        hits: list[GBrainHit] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            slug = str(row.get("slug") or row.get("id") or "")
            if slug_prefix and not slug.startswith(slug_prefix):
                continue
            snippet = str(
                row.get("chunk_text")
                or row.get("snippet")
                or row.get("content")
                or row.get("text")
                or ""
            ).strip()
            if not slug and not snippet:
                continue
            title = str(row.get("title") or slug.rsplit("/", 1)[-1] or "memory")
            try:
                score = float(row.get("score", 0.0))
            except (TypeError, ValueError):
                score = 0.0
            hits.append(
                GBrainHit(
                    slug=slug,
                    title=title,
                    snippet=snippet,
                    score=score,
                    source_id=str(row.get("source_id") or "default"),
                )
            )
            if len(hits) >= limit:
                break
        return hits

    def put_turn_page(
        self,
        *,
        session_id: str,
        user_content: str,
        assistant_content: str,
        platform: str = "web",
        profile_slug: str = "",
        timeout_s: float = DEFAULT_WRITE_TIMEOUT_S,
    ) -> str:
        safe_session = _safe_segment(session_id)
        ts_ms = int(time.time() * 1000)
        uid = uuid.uuid4().hex[:8]
        prefix = f"profiles/{_safe_segment(profile_slug)}/" if profile_slug else ""
        slug = f"{prefix}sessions/{safe_session}/turn-{ts_ms}-{uid}"
        markdown = (
            f"# Session {safe_session} Turn\n\n"
            f"- platform: {platform}\n"
            f"- session_id: {safe_session}\n"
            f"- timestamp_ms: {ts_ms}\n\n"
            f"## User\n\n{user_content}\n\n"
            f"## Assistant\n\n{assistant_content}\n"
        )
        self.call_tool(
            "put_page",
            {
                "slug": slug,
                "content": markdown,
                "request_id": str(uuid.uuid4()),
            },
            timeout_s=timeout_s,
        )
        return slug
