"""Exercise SDK registration, isolated transport and discovery without vendor credentials."""

import asyncio
import json
import os
import subprocess
import sys
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
from mcp.types import CallToolResult, TextContent

from mcp_incident_brief import server


def json_result(data: object) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=json.dumps(data))])


def test_offline_registration() -> None:
    asyncio.run(server.self_test())
    assert len(server.DESCRIPTION) == 7
    assert server.Settings(1234).headers() == {}


@pytest.mark.parametrize("value", ["10.0.0.1:1234", 'x"} or up{host="', "foo|bar", "a" * 129])
def test_invalid_selector(value: str) -> None:
    with pytest.raises(ValueError):
        server.Settings(host=value)


def test_time_bounds() -> None:
    server.validate_end("")
    server.validate_end(datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"))
    for bad in ("yesterday", "2000-01-01T00:00:00Z", "2099-12-31T23:59:00Z"):
        with pytest.raises(ValueError):
            server.validate_end(bad)
    with pytest.raises(ValueError):
        server.Settings(port=65536)


def test_private_token_file(tmp_path: Path) -> None:
    path = tmp_path / "token"
    path.write_text("example-token\n")
    path.chmod(0o600)
    cfg = server.Settings(token_file=path)
    assert cfg.headers() == {"Authorization": "Bearer example-token"}
    path.chmod(0o640)
    with pytest.raises(ValueError):
        cfg.headers()
    path.chmod(0o600)
    path.write_text("token\nextra")
    with pytest.raises(ValueError):
        cfg.headers()


@pytest.mark.parametrize(
    ("kind", "include", "expose"),
    [
        ("correlate_incident", False, True),
        ("incident_summary", False, False),
        ("incident_summary", True, True),
        ("backup_freshness", True, False),
    ],
)
def test_fixed_reader_scope(kind: str, include: bool, expose: bool) -> None:
    client = AsyncMock()
    client.call_tool.return_value = json_result({"ok": False, "error": {"message": "sensitive"}})
    error = asyncio.run(server.run_workflow(client, {"tool": kind, "include_uptime": include}))
    method, payload = client.call_tool.await_args.args
    assert method == "code_execution"
    providers = ["prometheus", "grafana"] + (["uptimerobot"] if expose else [])
    assert payload["options"]["allowed_servers"] == providers
    assert error["status"] == "unknown"
    assert "sensitive" not in str(error)


def test_offline_cli_ignores_live_credentials() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "mcp_incident_brief.server", "--self-test"],
        env=os.environ | {"INCIDENT_PROXY_TOKEN_FILE": "/nonexistent", "INCIDENT_HOST": "*"},
        text=True,
        capture_output=True,
        check=True,
        timeout=15,
    )
    assert "7 read-only" in result.stdout


def test_loopback_mcp_handshake_and_bounded_workflow() -> None:
    seen: list[dict[str, Any]] = []

    class Proxy(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            assert self.path == "/mcp"
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append(request)
            if request["method"] == "initialize":
                response = {
                    "protocolVersion": request["params"]["protocolVersion"],
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fixture", "version": "1"},
                }
            elif request["method"] == "tools/list":
                response = {"tools": []}
            elif request["method"] == "tools/call":
                value = {
                    "tool": "service_failures",
                    "status": "ok",
                    "coverage": "complete",
                    "checks": {},
                }
                response = json_result({"ok": True, "value": value}).model_dump(exclude_none=True)
            elif request["method"] == "notifications/initialized":
                self.send_response(202)
                self.end_headers()
                return
            else:
                self.send_error(404)
                return
            payload = json.dumps(
                {"jsonrpc": "2.0", "id": request["id"], "result": response}
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with ThreadingHTTPServer(("127.0.0.1", 0), Proxy) as listener:
        thread = threading.Thread(target=listener.serve_forever, daemon=True)
        thread.start()
        try:
            cfg = server.Settings(port=listener.server_port)
            result = asyncio.run(server.query(cfg, {"tool": "service_failures", "minutes": 20}))
        finally:
            listener.shutdown()
            thread.join(timeout=3)
    assert result["status"] == "ok"
    args = [r["params"] for r in seen if r["method"] == "tools/call"]
    assert [x["name"] for x in args] == ["code_execution"]
    call = args[0]["arguments"]
    assert call["input"] == {"tool": "service_failures", "minutes": 20}
    assert call["options"]["allowed_servers"] == ["prometheus", "grafana"]
    assert call["options"]["max_tool_calls"] == 12
    assert call["code"] == server.SCRIPT


def test_script_fixture() -> None:
    subprocess.run(["node", str(Path(__file__).with_name("workflow.cjs"))], check=True, timeout=10)
