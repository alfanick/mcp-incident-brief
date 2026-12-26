// One entry point for MCPProxy's stored-script VM and the Python stdio adapter.
// Provider names, tool names and query templates are fixed. Input is data only.
(function brief(params) {
  "use strict";
  const kind = params.tool || "infrastructure_health";
  const all = ["infrastructure_health", "incident_summary", "correlate_incident"].includes(kind);
  const selected = ["backup_freshness", "container_health", "service_failures", "sync_health"];
  if (!all && !selected.includes(kind)) throw Error("Unknown report type");
  const host = params.host || "";
  const uid = params.loki_uid || "";
  const minutes = params.minutes ?? 60;
  const threshold = params.max_age_hours ?? 36;
  const now = Date.now();
  const end = params.end ? Date.parse(params.end) : now;
  const start = end - minutes * 60000;
  const namePattern = /^[a-zA-Z0-9_.-]{1,128}$/;
  if ((host && (typeof host !== "string" || !namePattern.test(host))) ||
      (uid && (typeof uid !== "string" || !namePattern.test(uid)))) throw Error("Invalid selector");
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > 360 ||
      !Number.isInteger(threshold) || threshold < 1 || threshold > 720) throw Error("Invalid bounds");
  if ((params.end && !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/.test(params.end)) ||
      !Number.isFinite(end) || end > now + 60000 || end < now - 90 * 86400000)
    throw Error("Use a UTC end within the last 90 days");
  const when = new Date(end).toISOString();
  const window = minutes + "m";
  const filter = host ? 'host="' + host + '"' : 'host=~".+"';
  const checks = {};
  const warnings = [];
  const report = {tool: kind, host: host || "*", start: new Date(start).toISOString(),
                  end: when, checks, warnings};
  const incidents = kind === "incident_summary" || kind === "correlate_incident";
  const external = kind === "correlate_incident" || (incidents && params.include_uptime === true);
  const requests = [];
  const handlers = [];
  const safeName = (s) => typeof s === "string" && /^[\w.@:-]{1,96}$/.test(s) ? s : "[redacted]";
  const want = (k) => all || kind === k;

  function body(r) {
    if (!r?.ok || !r.result || r.result.isError) return null;
    const x = r.result.structuredContent ?? r.result.content?.[0]?.text ?? r.result;
    try { return typeof x === "string" ? JSON.parse(x) : x; } catch (_) { return null; }
  }
  function unavailable(key, reason) {
    checks[key] = {status: "unknown", reason};
    warnings.push(key + ": " + reason);
  }
  function enqueue(server, tool, args, key, handle) {
    requests.push({server, tool, args});
    handlers.push((r) => {
      const data = body(r);
      if (data == null) return unavailable(key, "provider unavailable");
      try { handle(data); } catch (_) { unavailable(key, "unexpected provider response"); }
    });
  }
  // Return the worst ten samples per diagnostic, without repository URLs, raw
  // log text, image names, arbitrary labels or links supplied by upstream tools.
  function prom(key, expr, unit, classify, identity, direction) {
    const query = (direction || "topk") + "(11, " + expr + ")";
    enqueue("prometheus", "execute_query", {query, time: when}, key, (d) => {
      if (!Array.isArray(d.result) || d.resultType !== "vector") throw Error();
      if (!d.result.length) return unavailable(key, "no samples");
      const rows = d.result.map((row) => {
        const raw = row.value?.[1];
        const value = Number(raw);
        if (raw == null || raw === "" || !Number.isFinite(value)) throw Error();
        const sample = {host: safeName(row.metric.host), value: Math.round(value * 100) / 100,
                        state: classify(value)};
        if (identity) sample[identity] = safeName(row.metric[identity]);
        return sample;
      });
      const issues = rows.filter((s) => s.state !== "ok");
      const ordered = issues.concat(rows.filter((s) => s.state === "ok"));
      if (rows.length > 10) warnings.push(key + ": limited to ten samples");
      checks[key] = {status: issues.length ? "attention" : "ok", unit,
                     samples: ordered.slice(0, 10), truncated: rows.length > 10};
    });
  }
  const positive = (label) => (n) => n > 0 ? label : "ok";
  if (all) {
    prom("scrape_failures", "sum by(host) (1 - min_over_time(up{" + filter + "}[" + window + "]))",
         "targets", positive("scrape_failed"));
  }
  if (want("backup_freshness")) {
    report.max_age_hours = threshold;
    prom("backup_age", "(time() - max by(host,repo) (restic_backup_timestamp{" + filter + "})) / 3600",
         "hours", (n) => n < -1/60 ? "clock_skew" : n > threshold ? "stale" : "ok", "repo");
    prom("backup_check", "min by(host,repo) (restic_check_success{" + filter + "})",
         "success", (n) => n === 1 ? "ok" : "check_failed", "repo", "bottomk");
  }
  if (want("container_health")) {
    prom("container_state", "sum by(host) (podman_container_state{" + filter + "} != bool 2)",
         "containers", positive("not_running"));
    prom("container_health", "sum by(host) (max_over_time((podman_container_health{" + filter +
         "} == bool 1)[" + window + ":1m]))", "containers", positive("unhealthy"));
  }
  if (want("service_failures")) {
    prom("services", 'max by(host,name) (max_over_time(node_systemd_unit_state{' + filter +
         ',state="failed"}[' + window + ']))', "failed", positive("failed"), "name");
  }
  if (want("sync_health")) {
    prom("sync_pending", 'max by(host,folder) (syncthing_model_folder_summary{' + filter +
         ',scope="need",type="files"})', "files", positive("pending"), "folder");
    prom("sync_conflicts", "sum by(host) (increase(syncthing_model_folder_conflicts_total{" +
         filter + "}[" + window + "]))", "estimated new conflicts", positive("conflicts"));
  }

  if (incidents || kind === "service_failures") {
    let source = uid;
    if (!source) {
      const found = body(call_tool("grafana", "list_datasources", {type: "loki", limit: 2}));
      const sources = found?.datasources;
      if (sources?.length === 1 && !found.hasMore) source = sources[0].uid;
    }
    if (!source || !namePattern.test(source)) {
      unavailable("logs", "select one available Loki data source");
    } else {
      for (const key of ["log_volume", "log_errors"]) {
        const matcher = key === "log_volume" ? "" : ' |~ "(?i)(error|failed|fatal|panic)"';
        const logql = "sum(count_over_time({" + filter + "}" + matcher + " [" + window + "]))";
        enqueue("grafana", "query_loki_logs", {datasourceUid: source, queryType: "instant",
                endRfc3339: when, logql, limit: 1}, key, (d) => {
          if (!Array.isArray(d.data) || d.metadata?.resultsTruncated) throw Error();
          if (!d.data.length && key === "log_volume") return unavailable(key, "no log coverage");
          const n = d.data.length ? Number(d.data[0].value) : 0;
          if (!Number.isFinite(n) || n < 0) throw Error();
          if (!n && key === "log_volume") return unavailable(key, "no log coverage");
          checks[key] = {status: key === "log_errors" && n ? "attention" : "ok", lines: n};
        });
      }
    }
  }
  if (external) {
    const timeRange = report.start + "/" + report.end;
    enqueue("uptimerobot", "list-incidents", {timeRange, limit: 50}, "uptime", (d) => {
      const rows = Array.isArray(d) ? d : d.incidents ?? d.data?.incidents ?? d.data ?? d.results ?? d.items;
      if (!Array.isArray(rows)) throw Error();
      function parse(t) {
        if (typeof t === "number") return t < 1e12 ? t * 1000 : t;
        return Date.parse(t);
      }
      // The hosted reader reports resolved durations as "1d 2h 3m 4s".
      function seconds(raw) {
        if (typeof raw === "number" || (typeof raw === "string" && /^\d+$/.test(raw)))
          return Number(raw);
        if (typeof raw !== "string" || !/^(?:\d+[wdhms]\s*)+$/.test(raw)) throw Error();
        const factor = {w:604800, d:86400, h:3600, m:60, s:1};
        return raw.match(/\d+[wdhms]/g).reduce((total, part) =>
          total + Number(part.slice(0, -1)) * factor[part.slice(-1)], 0);
      }
      let count = 0;
      for (const incident of rows.slice(0, 50)) {
        const from = parse(incident.startedAt ?? incident.started_at ?? incident.startTime ??
                           incident.start_time ?? incident.datetime ?? incident.createdAt ??
                           incident.startDate ?? incident.started ?? incident.start);
        const until = incident.resolvedAt ?? incident.resolved_at ?? incident.endTime ??
                      incident.end_time ?? incident.endedAt ?? incident.endDate ?? incident.end;
        const active = /^(open|ongoing|active)$/i.test(incident.status || "");
        let to = Infinity;
        if (until != null) to = parse(until);
        else if (!active && incident.duration != null) to = from + seconds(incident.duration) * 1000;
        else if (/^resolved$/i.test(incident.status || "")) throw Error();
        if (!Number.isFinite(from) || Number.isNaN(to) || to < from) throw Error();
        if (from <= end && to >= start) count++;
      }
      checks.uptime = {status: count ? "attention" : "unknown", overlapping: count,
                       inspected: Math.min(rows.length, 50), scope: "provider first page"};
      warnings.push("uptime: account-wide sample, temporal overlap only");
    });
  }
  const results = call_tools(requests, {max_parallel: 3});
  handlers.forEach((handle, i) => handle(results?.[i]));
  if (checks.log_volume?.status === "unknown" && checks.log_errors?.status === "ok")
    unavailable("log_errors", "no log coverage");
  const states = Object.keys(checks).map((key) => checks[key].status);
  report.coverage = states.every((s) => s === "unknown") ? "missing" : warnings.length ?
                    "partial" : "complete";
  report.status = states.includes("attention") ? "attention" :
                  report.coverage === "complete" ? "ok" : "unknown";
  return report;
})(input);
