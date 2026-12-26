"""A stdio facade for a fixed, read-only MCPProxy monitoring workflow."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from pathlib import Path
from typing import Annotated, Any

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.server.fastmcp import FastMCP
from mcp.types import CallToolResult, TextContent, ToolAnnotations
from pydantic import Field

SCRIPT = files("mcp_incident_brief").joinpath("incident-brief.js").read_text(encoding="utf8")
PROXY_TIMEOUT = 28
DESCRIPTION = {
    "infrastructure_health": "Report monitoring, backup, container, systemd and sync signals.",
    "incident_summary": "Summarize infrastructure and errors in one window.",
    "backup_freshness": "Show latest backup age by repository and repository check status.",
    "container_health": "Count non-running and unhealthy Podman containers by host.",
    "service_failures": "Find failed systemd units and aggregate Loki error counts.",
    "sync_health": "Show pending Syncthing files and estimated new conflicts.",
    "correlate_incident": "Compare the incident window with available UptimeRobot incidents.",
}
SELECTOR = re.compile(r"[A-Za-z0-9_.-]{1,128}")
UTC_END = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?Z")
type Report = dict[str, Any]


@dataclass(frozen=True)
class Settings:
    port: int = 8080
    host: str = ""
    loki_uid: str = ""
    token_file: Path | None = None

    def __post_init__(self) -> None:
        if not 1 <= self.port <= 65535:
            raise ValueError("Proxy port must be 1-65535")
        for value in (self.host, self.loki_uid):
            if value and not SELECTOR.fullmatch(value):
                raise ValueError("Invalid host or Loki selector")

    def headers(self) -> dict[str, str]:
        if self.token_file is None:
            return {}
        with self.token_file.open("r", encoding="ascii") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > 4096:
                raise ValueError("Expected a private token file")
            token = stream.read(4097).strip()
        if not token or len(token) > 4096 or not token.isprintable() or " " in token:
            raise ValueError("Invalid token file")
        return {"Authorization": f"Bearer {token}"}


def as_json(response: CallToolResult) -> Report:
    """Read only a JSON envelope. Never forward proxy transport errors or debug fields."""
    if not response.isError:
        if response.structuredContent:
            return response.structuredContent
        for part in response.content:
            if isinstance(part, TextContent):
                result = json.loads(part.text)
                if isinstance(result, dict):
                    return result
    return {}


def unavailable(kind: str, reason: str) -> Report:
    return {
        "tool": kind,
        "status": "unknown",
        "coverage": "missing",
        "checks": {},
        "warnings": [reason],
    }


async def run_workflow(session: ClientSession, params: Report) -> Report:
    kind = params["tool"]
    allowed = ["prometheus", "grafana"]
    payload = dict(params)
    if kind == "correlate_incident" or (kind == "incident_summary" and params["include_uptime"]):
        allowed.append("uptimerobot")
    response = as_json(
        await session.call_tool(
            "code_execution",
            {
                "language": "javascript",
                "code": SCRIPT,
                "input": payload,
                "options": {
                    "allowed_servers": allowed,
                    "max_tool_calls": 12,
                    "timeout_ms": 18_000,
                },
            },
        )
    )
    value = response.get("value")
    if (
        response.get("ok") is True
        and isinstance(value, dict)
        and value.get("tool") == kind
        and isinstance(value.get("checks"), dict)
        and value.get("coverage") in ("missing", "partial", "complete")
    ):
        return value
    return unavailable(kind, "Monitoring workflow did not return a valid response")


async def query(settings: Settings, params: Report) -> Report:
    """Use one short-lived loopback MCP session per report, never a caller-selected URL."""
    try:
        async with asyncio.timeout(PROXY_TIMEOUT):
            headers = await asyncio.to_thread(settings.headers)
            async with (
                httpx.AsyncClient(
                    headers=headers,
                    timeout=24,
                    follow_redirects=False,
                    trust_env=False,
                ) as client,
                streamable_http_client(
                    f"http://127.0.0.1:{settings.port}/mcp", http_client=client
                ) as (receive, send, _),
                ClientSession(receive, send) as session,
            ):
                await session.initialize()
                return await run_workflow(session, params)
    except TimeoutError:
        return unavailable(params["tool"], "Local monitoring proxy timed out")
    except Exception:
        return unavailable(params["tool"], "Check loopback MCPProxy, access and provider status")


def validate_end(end: str) -> None:
    if not end:
        return
    if not UTC_END.fullmatch(end):
        raise ValueError("Use a UTC timestamp ending in Z")
    age = datetime.now(UTC) - datetime.fromisoformat(end)
    if age < -timedelta(minutes=1) or age > timedelta(days=90):
        raise ValueError("End must be within the last 90 days")


def build_server(settings: Settings) -> FastMCP:
    server = FastMCP("Incident Brief", log_level="WARNING")

    def register(kind: str, description: str) -> None:
        @server.tool(
            name=kind,
            description=description,
            annotations=ToolAnnotations(
                readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True
            ),
        )
        async def summarize(
            host: Annotated[
                str,
                Field(
                    description="Exact host label. Empty uses the server default or all hosts.",
                    max_length=128,
                ),
            ] = "",
            minutes: Annotated[int, Field(ge=1, le=360)] = 60,
            end: Annotated[
                str, Field(description="UTC end, for example 2026-06-10T12:00:00Z. Empty uses now.")
            ] = "",
            max_age_hours: Annotated[
                int, Field(ge=1, le=720, description="Backup age warning threshold.")
            ] = 36,
            include_uptime: Annotated[
                bool,
                Field(
                    description="Use UptimeRobot for incident_summary, always on for correlation."
                ),
            ] = False,
        ) -> Report:
            if host and not SELECTOR.fullmatch(host):
                raise ValueError("Invalid host label")
            validate_end(end)
            return await query(
                settings,
                {
                    "tool": kind,
                    "host": host or settings.host,
                    "loki_uid": settings.loki_uid,
                    "minutes": minutes,
                    "end": end,
                    "max_age_hours": max_age_hours,
                    "include_uptime": include_uptime,
                },
            )

    for kind, description in DESCRIPTION.items():
        register(kind, description)
    return server


async def self_test() -> None:
    tools = await build_server(Settings()).list_tools()
    if {t.name for t in tools} != DESCRIPTION.keys() or not all(
        t.annotations and t.annotations.readOnlyHint for t in tools
    ):
        raise RuntimeError("Invalid read-only inventory")
    if not all(name in SCRIPT for name in DESCRIPTION) or "call_tools(" not in SCRIPT:
        raise RuntimeError("Incomplete workflow resource")
    print(f"OK: {len(tools)} read-only tools and bundled incident script (offline)")


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Serve read-only incident summaries over stdio.")
    parser.add_argument(
        "--port",
        type=int,
        default=os.getenv("INCIDENT_PROXY_PORT", "8080"),
        help="MCPProxy loopback port (INCIDENT_PROXY_PORT, default 8080)",
    )
    parser.add_argument("--self-test", action="store_true", help="Check tool registration offline")
    args = parser.parse_args(argv)
    if args.self_test:
        asyncio.run(self_test())
        return
    token = os.getenv("INCIDENT_PROXY_TOKEN_FILE")
    try:
        settings = Settings(
            port=args.port,
            host=os.getenv("INCIDENT_HOST", ""),
            loki_uid=os.getenv("INCIDENT_LOKI_UID", ""),
            token_file=Path(token) if token else None,
        )
    except ValueError as exc:
        parser.error(str(exc))
    build_server(settings).run(transport="stdio")


if __name__ == "__main__":
    main()
