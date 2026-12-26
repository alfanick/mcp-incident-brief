# MCP Incident Brief

Seven read-only reports for an MCPProxy installation with Prometheus, Grafana/Loki
and optional UptimeRobot. Investigate a time window without returning raw log
lines, credentials, repository URLs or provider error bodies. The same JavaScript
workflow powers a Python stdio adapter and a standalone MCPProxy stored script.

## Install

Use Python 3.12 or newer with [uv](https://docs.astral.sh/uv/). From a release
archive or checkout, run:

```sh
uv sync --frozen --python 3.12 --no-dev
.venv/bin/mcp-incident-brief --self-test
.venv/bin/mcp-incident-brief --help
```

The self-test checks the bundled script and tool inventory offline. The default
command speaks MCP over stdio and reads from a proxy on the same machine.
Configure an **absolute** executable path and substitute the proxy's actual
loopback port. Example MCPProxy server entry:

```json
{
  "name": "incident_brief",
  "command": "/opt/mcp-incident-brief/.venv/bin/mcp-incident-brief",
  "args": ["--port", "8080"],
  "enabled": true,
  "isolation": {"enabled": false}
}
```

The adapter opens a separate Streamable HTTP session at
`http://127.0.0.1:<port>/mcp` per call. It runs a bundled, fixed JavaScript
program through MCPProxy's [code_execution](https://docs.mcpproxy.app/features/code-execution/)
tool. Only the named monitoring upstreams are eligible for nested calls. Do
not point an upstream back at this adapter. Enable code execution, leave
capacity for a nested request, and give the outer tool at least 30 seconds.
When the proxy's execution pool is limited to a single worker, call this
adapter directly or use the stored script instead of nesting it inside
another JavaScript execution.

| Setting | Default | Meaning |
| --- | --- | --- |
| `INCIDENT_PROXY_PORT` | 8080 | MCPProxy loopback port. `--port` takes precedence. |
| `INCIDENT_PROXY_TOKEN_FILE` | unset | Path to a private, owner-only file containing a bare bearer token. Use a restricted monitoring credential. |
| `INCIDENT_HOST` | empty | Default exact `host` label. Empty selects all nonempty hosts. This is a filter, not an access boundary. |
| `INCIDENT_LOKI_UID` | empty | Loki data source UID. Automatic discovery requires exactly one Loki source. |

Keep all real configuration outside this repository. Restrict the MCPProxy
profile to read operations on the monitoring providers with code execution
enabled. Monitor labels can identify machines and repositories. Restrict who
can view the resulting summaries.

## Reports

| Tool | Evidence |
| --- | --- |
| `infrastructure_health` | Target scrape failures plus backup, container, unit and sync signals |
| `incident_summary` | Infrastructure signals and log counts, optionally external incidents |
| `backup_freshness` | Latest snapshot age and latest repository check by host and repository |
| `container_health` | Current non-running count and unhealthy containers seen during the window |
| `service_failures` | Systemd units observed failed during the window and log counts |
| `sync_health` | Pending Syncthing files and estimated new conflicts |
| `correlate_incident` | Incident summary with a read-only UptimeRobot overlap check |

Every report accepts an empty object. Optional inputs are `host` (exact
label), `minutes` (1–360, default 60), `end` (UTC RFC 3339 ending in Z,
within 90 days, default now), and `max_age_hours` (1–720, default 36).
`include_uptime` enables the external check for `incident_summary`.
`correlate_incident` always requests it. Use a narrow window and a specific
host when available. Inputs cannot supply queries, arbitrary servers, tool
names or URLs.

For a smoke check, call `infrastructure_health` with `{}`. A report contains
`status`, `coverage`, `checks` and `warnings`. Unknown, absent or malformed
provider data is never a successful measurement. The adapter limits results
to ten samples per diagnostic, reports truncation and flags future backup
timestamps. `attention` signals review: a stopped container may be intentional,
a pending file may be syncing normally, and a log keyword match alone does
not establish a root cause. External incidents are account-wide temporal
matches. A partial or empty incident page cannot prove availability.

### Provider compatibility

- **prometheus** must expose `execute_query` with Prometheus vector results.
  Queries use the `host` label, `up`, `restic_backup_timestamp`,
  `restic_check_success`, `podman_container_state` (2 running),
  `podman_container_health` (1 unhealthy), `node_systemd_unit_state`,
  `syncthing_model_folder_summary` and `syncthing_model_folder_conflicts_total`.
  Adjust exporter label conventions in the source before deployment if needed.
- **grafana** must expose `query_loki_logs` and, unless a UID is set,
  `list_datasources`. Only instant LogQL count queries are used. The error
  pattern covers error, failed, fatal and panic, case-insensitively.
- **uptimerobot** optionally exposes the official
  [UptimeRobot MCP](https://uptimerobot.com/mcp/) `list-incidents` tool.
  Authorize it with a read-only credential on the proxy. No UptimeRobot key
  goes into the stdio adapter.

### Stored-script alternative

Copy `src/mcp_incident_brief/incident-brief.js` as a regular file into
`scripts/incident-brief.js` next to the proxy's active configuration. Use
atomic replacement when upgrading. Call the proxy's `code_execution` tool:

```json
{
  "script": "incident-brief",
  "input": {"tool": "incident_summary", "minutes": 30},
  "options": {
    "allowed_servers": ["prometheus", "grafana", "uptimerobot"],
    "max_tool_calls": 12,
    "timeout_ms": 18000
  }
}
```

The script takes the same report arguments, plus an optional `loki_uid`.
The stored version does not read the adapter's environment. Neither mode
uses durable caches or needs write operations on monitored systems.

## Development

Node.js 20+ is used by the fixture tests only. No live credentials are needed.

```sh
uv sync --frozen --python 3.12
uv run --frozen ruff check .
uv run --frozen ruff format --check .
uv run --frozen mypy src tests
uv run --frozen pytest -q
```

Tests run deterministic JavaScript fixtures, validate the stdio inventory and
exercise the MCP HTTP handshake against a disposable loopback server.

## License

MIT. See [LICENSE](LICENSE).

## Releases

The [deployment guide](DEPLOY.md) covers GitHub Actions releases, signature
verification, optional six-hour updates and rollback. Pull requests and tags
run the locked test suite, type checks, dependency audit, secret scan and CodeQL.
