// Execute the identical stored script against deterministic in-memory upstreams.
const assert = require("node:assert/strict");
const {readFileSync} = require("node:fs");
const {join} = require("node:path");
const vm = require("node:vm");
const script = new vm.Script(readFileSync(join(__dirname, "../src/mcp_incident_brief/incident-brief.js"), "utf8"));
const end = new Date(Date.now() - 60000).toISOString();
const vector = (value) => ({resultType:"vector", result:[{
  metric: {host:"node.test", repo:"archive", repo_uri:"sensitive", folder:"queue", name:"app.service"},
  value:[0, String(value)]
}]});
const ok = (obj) => ({ok:true,result:{content:[{type:"text",text:JSON.stringify(obj)}]}});
function run(input, override = () => undefined) {
  let calls = 0;
  function dispatch(server, tool, args) {
    calls++;
    const replacement = override(server, tool, args);
    if (replacement !== undefined) return replacement;
    if (server === "prometheus" && tool === "execute_query") {
      assert.equal(args.time, end);
      assert.match(args.query, /host="node.test"/);
      return {ok:true,result:{structuredContent:vector(args.query.includes("restic_check") ? 1 : 0)}};
    }
    if (server === "grafana" && tool === "list_datasources") return ok({datasources:[{uid:"logs"}]});
    if (server === "grafana" && tool === "query_loki_logs") {
      assert.equal(args.queryType, "instant");
      assert.equal(args.datasourceUid, "logs");
      assert.match(args.logql, /^sum\(count_over_time/);
      return ok({data:args.logql.includes("error") ? [] : [{value:20}]});
    }
    if (server === "uptimerobot" && tool === "list-incidents") {
      assert.equal(args.timeRange, new Date(Date.parse(end)-60*60000).toISOString()+"/"+end);
      assert.equal(args.limit, 50);
      return ok({incidents:[
        {startedAt:new Date(Date.parse(end)-10*86400000).toISOString(), status:"Resolved",duration:"4d 4h 37m 47s"},
        {startedAt:new Date(Date.parse(end) - 15*60000).toISOString(),url:"sensitive"},
        {startedAt:new Date(Date.parse(end) + 15*60000).toISOString()},
      ]});
    }
    assert.fail("Unexpected upstream read");
  }
  const result=script.runInNewContext({
    input:{end,host:"node.test",...input}, call_tool:dispatch,
    call_tools:(batch,opts)=>{
      assert.equal(opts.max_parallel,3);
      return batch.map(r=>dispatch(r.server,r.tool,r.args));
    }
  },{timeout:1000});
  assert.ok(calls<=12);
  assert.ok(!JSON.stringify(result).includes("sensitive"));
  return result;
}
for (const tool of ["backup_freshness","service_failures","sync_health","container_health",
                     "infrastructure_health","incident_summary"]) {
  assert.equal(run({tool}).status,"ok");
}
const correlation=run({tool:"correlate_incident"});
assert.equal(correlation.checks.uptime.overlapping,1);
assert.equal(correlation.status,"attention");
const missing = run({tool:"correlate_incident"}, s=>s==="uptimerobot" ? {ok:false} : undefined);
assert.equal(missing.coverage,"partial");
assert.equal(missing.checks.uptime.status,"unknown");
assert.equal(missing.checks.log_volume.status,"ok");
assert.equal(run({tool:"incident_summary"},()=>({ok:false,error:"sensitive"})).coverage,"missing");
const malformed=run({tool:"incident_summary"},s=>s==="grafana" ? ok({datasources:[]}) : undefined);
assert.equal(malformed.checks.logs.status,"unknown");
assert.equal(malformed.status,"unknown");
for (const [age,expected] of [[-2,"clock_skew"],[37,"stale"],[0,"ok"]]) {
  const result=run({tool:"backup_freshness"},(s,t,a)=>a.query.includes("time()") ? ok(vector(age)) : undefined);
  assert.equal(result.checks.backup_age.samples[0].state,expected);
}
const truncated=run({tool:"sync_health"},()=>ok({resultType:"vector",result:Array(11).fill(vector(1).result[0])}));
assert.equal(truncated.coverage,"partial");
assert.equal(truncated.checks.sync_pending.samples.length,10);
assert.equal(run({},()=>ok({resultType:"vector",result:[]})).status,"unknown");
assert.equal(run({},()=>ok(vector("NaN"))).status,"unknown");
for (const input of [{minutes:0},{minutes:361},{host:'a"} or up{'},{tool:"shell"},
                     {end:"bad"}]) {
  assert.throws(()=>run(input));
}
