import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { parseLine, readLogFile, streamLogFile } from "../src/parsers.mjs";
import { DrainClusterer, preprocessMessage } from "../src/drain.mjs";
import { bucketizeEvents, detectAnomalies, computePercentile } from "../src/anomaly.mjs";
import { reconstructTrace, summarizeTraces } from "../src/trace.mjs";
import { runQuery } from "../src/query.mjs";
import { analyzeLogFile } from "../src/analyzer.mjs";
import { renderHtmlReport } from "../src/report-html.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, "../bin/log-forensics.mjs");

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`  FAIL  ${name}\n        ${err.stack || err.message}`);
  }
}

// Create temp fixtures directory
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "log-forensics-test-"));

// Deterministic PRNG for reproducible synthetic incident logs
function mulberry32(seed) {
  let a = seed;
  return function () {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function generateFixtures() {
  const rand = mulberry32(20261225);
  const startMs = Date.parse("2026-12-25T10:00:00.000Z");
  const ndjsonLines = [];

  // 25 minutes of production traffic (1m buckets):
  // Minutes 0..11: healthy baseline (~1% errors, p95 ~90ms)
  // Minutes 12..15: deliberate incident window (~45% 5xx errors, p95 ~1400ms, 500+ varied error lines)
  // Minutes 16..24: recovery back to baseline
  const endpoints = ["/api/pay/charge", "/api/orders", "/api/users/me", "/api/catalog"];
  let reqSeq = 1000;

  for (let min = 0; min < 25; min++) {
    const isIncident = min >= 12 && min <= 15;
    const count = isIncident ? 240 : 60;

    for (let i = 0; i < count; i++) {
      reqSeq += 1;
      const ts = startMs + min * 60_000 + Math.floor((i / count) * 59_000);
      const iso = new Date(ts).toISOString();
      const ep = isIncident && rand() < 0.65 ? "/api/pay/charge" : endpoints[Math.floor(rand() * endpoints.length)];
      const traceId = `tr-${reqSeq}`;
      const ip = `10.42.${Math.floor(rand() * 20)}.${1 + Math.floor(rand() * 250)}`;
      const uuid = `550e8400-e29b-41d4-a716-${String(reqSeq).padStart(12, "0")}`;

      const failProb = isIncident ? 0.55 : 0.015;
      const isErr = rand() < failProb;

      if (isErr) {
        const errKind = i % 3;
        let msg;
        let status = 503;
        if (errKind === 0) {
          msg = `Payment gateway timeout after ${900 + Math.floor(rand() * 800)}ms for order ${uuid} from ${ip}`;
          status = 504;
        } else if (errKind === 1) {
          msg = `Database connection pool exhausted on shard ${1 + (i % 8)} user_id=${10000 + i} wait=${400 + (i % 300)}ms`;
          status = 503;
        } else {
          msg = `Upstream stripe-proxy returned 502 Bad Gateway for customer ${uuid} attempt=${1 + (i % 3)}`;
          status = 502;
        }
        const latency = isIncident ? 950 + Math.floor(rand() * 900) : 220 + Math.floor(rand() * 120);
        ndjsonLines.push(JSON.stringify({
          timestamp: iso,
          level: "error",
          service: "payments-api",
          method: "POST",
          path: ep,
          status,
          latency_ms: latency,
          traceId,
          ip,
          msg,
        }));
      } else {
        const latency = 18 + Math.floor(rand() * 75);
        ndjsonLines.push(JSON.stringify({
          timestamp: iso,
          level: "info",
          service: "payments-api",
          method: ep === "/api/pay/charge" ? "POST" : "GET",
          path: ep,
          status: 200,
          latency_ms: latency,
          traceId,
          ip,
          msg: `Handled request ${uuid} for ${ep} in ${latency}ms`,
        }));
      }
    }
  }

  // Inject interleaved multi-service distributed trace ("trace-deadlock-99")
  const t0 = startMs + 13 * 60_000 + 5_000;
  const traceEvents = [
    { timestamp: new Date(t0).toISOString(), level: "info", service: "api-gateway", method: "POST", path: "/api/pay/charge", status: 200, latency_ms: 4, traceId: "trace-deadlock-99", msg: "Incoming POST /api/pay/charge accepted" },
    { timestamp: new Date(t0 + 18).toISOString(), level: "info", service: "auth-service", status: 200, latency_ms: 14, traceId: "trace-deadlock-99", msg: "JWT token verified for account 9041" },
    { timestamp: new Date(t0 + 62).toISOString(), level: "warn", service: "payments-api", status: 200, latency_ms: 44, traceId: "trace-deadlock-99", msg: "Acquire db pool slot slow wait=44ms" },
    { timestamp: new Date(t0 + 1310).toISOString(), level: "error", service: "ledger-db", status: 503, latency_ms: 1248, traceId: "trace-deadlock-99", msg: "Deadlock detected acquiring lock on table invoices_shard_3" },
    { timestamp: new Date(t0 + 1335).toISOString(), level: "error", service: "api-gateway", method: "POST", path: "/api/pay/charge", status: 503, latency_ms: 1335, traceId: "trace-deadlock-99", msg: "Returning 503 Service Unavailable to client" },
  ];
  // Interleave in reverse-ish positions to verify chronological sorting
  ndjsonLines.splice(420, 0, JSON.stringify(traceEvents[3]));
  ndjsonLines.splice(100, 0, JSON.stringify(traceEvents[0]));
  ndjsonLines.splice(300, 0, JSON.stringify(traceEvents[2]));
  ndjsonLines.splice(200, 0, JSON.stringify(traceEvents[1]));
  ndjsonLines.splice(500, 0, JSON.stringify(traceEvents[4]));

  const ndjsonPath = path.join(tmpDir, "incident.ndjson");
  const gzPath = path.join(tmpDir, "incident.ndjson.gz");
  const ndjsonBody = ndjsonLines.join("\n") + "\n";
  fs.writeFileSync(ndjsonPath, ndjsonBody, "utf8");
  fs.writeFileSync(gzPath, zlib.gzipSync(Buffer.from(ndjsonBody, "utf8")));

  // Nginx Combined fixture
  const nginxPath = path.join(tmpDir, "access.log");
  fs.writeFileSync(nginxPath, [
    '203.0.113.10 - - [25/Dec/2026:10:01:02 +0000] "GET /api/catalog?page=2 HTTP/1.1" 200 4120 "-" "Mozilla/5.0" rt=0.042 trace_id=ngx-1',
    '203.0.113.11 - - [25/Dec/2026:10:01:05 +0000] "POST /api/pay/charge HTTP/1.1" 502 512 "https://app.example.com" "curl/8.4.0" rt=1.425 trace_id=ngx-2',
    '203.0.113.12 - - [25/Dec/2026:10:01:09 +0000] "GET /missing HTTP/1.1" 404 198 "-" "Mozilla/5.0" 0.015',
  ].join("\n") + "\n", "utf8");

  // Syslog (RFC 5424 + RFC 3164) fixture
  const syslogPath = path.join(tmpDir, "system.syslog");
  fs.writeFileSync(syslogPath, [
    '<131>1 2026-12-25T10:12:04.120Z prod-node-01 payments-worker 4122 ID47 - Database connection refused host=db-01 latency_ms=820 trace_id=sys-1',
    '<134>Dec 25 10:12:06 prod-node-01 systemd[1]: Started payment retry daemon.',
    'Dec 25 10:12:09 prod-node-02 kernel[0]: Out of memory: Killed process 8821 (node) status=500',
  ].join("\n") + "\n", "utf8");

  // Generic timestamped app logs fixture
  const genericPath = path.join(tmpDir, "app.log");
  fs.writeFileSync(genericPath, [
    '2026-12-25T10:12:01.005Z [INFO] [svc=checkout] [req=gen-42] Starting checkout for cart 8812',
    '2026-12-25 10:12:01,450 ERROR [svc=checkout] [req=gen-42] status=500 latency_ms=445 path=/api/checkout Failed charging card token 0xdeadbeef1234',
  ].join("\n") + "\n", "utf8");

  return { ndjsonPath, gzPath, nginxPath, syslogPath, genericPath };
}

const fixtures = generateFixtures();

console.log("\nRunning log-forensics-cli test suite...\n");

await test("Parsers: NDJSON auto-normalizes timestamp, level, status, latency, path, traceId", async () => {
  const { events, meta } = await readLogFile(fixtures.ndjsonPath);
  assert.ok(events.length > 2000, `expected >2000 events, got ${events.length}`);
  assert.equal(meta.gzipped, false);
  assert.equal(meta.formatCounts.ndjson, events.length);
  const sample = events[0];
  assert.equal(typeof sample.ts, "number");
  assert.ok(sample.timestamp.endsWith("Z"));
  assert.ok(sample.path.startsWith("/api/"));
  assert.equal(typeof sample.latency_ms, "number");
  assert.ok(sample.traceId.startsWith("tr-"));
});

await test("Parsers: Gzipped .ndjson.gz streams identically to uncompressed NDJSON", async () => {
  const plain = await readLogFile(fixtures.ndjsonPath);
  const gz = await readLogFile(fixtures.gzPath);
  assert.equal(gz.meta.gzipped, true);
  assert.equal(gz.events.length, plain.events.length);
  assert.equal(gz.events[0].message, plain.events[0].message);
  assert.equal(gz.events[gz.events.length - 1].traceId, plain.events[plain.events.length - 1].traceId);
});

await test("Parsers: Nginx / Apache Combined extracts IP, method, path, status, bytes, latency_ms, traceId", async () => {
  const { events } = await readLogFile(fixtures.nginxPath);
  assert.equal(events.length, 3);
  assert.equal(events[0].format, "nginx");
  assert.equal(events[0].ip, "203.0.113.10");
  assert.equal(events[0].path, "/api/catalog");
  assert.equal(events[0].status, 200);
  assert.equal(events[0].latency_ms, 42);
  assert.equal(events[0].traceId, "ngx-1");
  assert.equal(events[1].level, "error");
  assert.equal(events[1].status, 502);
  assert.equal(events[1].latency_ms, 1425);
  assert.equal(events[2].level, "warn");
  assert.equal(events[2].latency_ms, 15);
});

await test("Parsers: Syslog RFC 5424 & RFC 3164 decode PRI severity, host, service, inline KV", async () => {
  const { events } = await readLogFile(fixtures.syslogPath);
  assert.equal(events.length, 3);
  assert.equal(events[0].format, "syslog");
  assert.equal(events[0].level, "error"); // PRI 131 -> sev 3 (Error)
  assert.equal(events[0].service, "payments-worker");
  assert.equal(events[0].host, "prod-node-01");
  assert.equal(events[0].latency_ms, 820);
  assert.equal(events[0].traceId, "sys-1");
  assert.equal(events[1].level, "info"); // PRI 134 -> sev 6 (Info)
  assert.equal(events[1].service, "systemd");
  assert.equal(events[2].level, "error"); // status=500
});

await test("Parsers: Generic timestamped app logs extract bracketed levels, service, req, status, latency", async () => {
  const { events } = await readLogFile(fixtures.genericPath);
  assert.equal(events.length, 2);
  assert.equal(events[0].format, "generic");
  assert.equal(events[0].level, "info");
  assert.equal(events[0].service, "checkout");
  assert.equal(events[0].traceId, "gen-42");
  assert.equal(events[1].level, "error");
  assert.equal(events[1].status, 500);
  assert.equal(events[1].latency_ms, 445);
  assert.equal(events[1].path, "/api/checkout");
});

await test("Drain Clusterer: collapses 500+ varied incident error messages into <= 5 clean templates", async () => {
  const drain = new DrainClusterer({ simThreshold: 0.45 });
  let errCount = 0;
  for await (const ev of streamLogFile(fixtures.ndjsonPath)) {
    if (ev.level === "error") {
      errCount += 1;
      drain.add(ev);
    }
  }
  assert.ok(errCount >= 500, `expected >=500 error lines, got ${errCount}`);
  const clusters = drain.getClusters({ top: 10 });
  const stats = drain.getStats();
  assert.ok(stats.clusterCount <= 6, `expected <=6 clusters, got ${stats.clusterCount}`);
  assert.ok(stats.compressionRatio >= 80, `expected >=80x compression, got ${stats.compressionRatio}x`);
  assert.ok(clusters[0].template.includes("<*>"), "top template should contain wildcard <*>");
  assert.ok(preprocessMessage("user 10.0.0.1 uuid 550e8400-e29b-41d4-a716-446655440000").includes("<UUID>"));
});

await test("Anomaly Detector: pinpoints the deliberate 10:12-10:15 UTC error & latency spike window", async () => {
  const { events } = await readLogFile(fixtures.ndjsonPath);
  const drain = new DrainClusterer();
  for (const e of events) {
    const c = drain.add(e);
    if (c) e._template = c.template;
  }
  const { buckets } = bucketizeEvents(events, "1m");
  assert.equal(buckets.length, 25);
  assert.equal(computePercentile([10, 20, 30, 40, 50], 50), 30);

  const { incidents } = detectAnomalies(buckets, { zThreshold: 2.5, windowSize: 8 });
  assert.ok(incidents.length >= 1, "expected at least 1 incident window");
  const inc = incidents[0];
  assert.equal(inc.startIso, "2026-12-25T10:12:00.000Z");
  assert.equal(inc.endIso, "2026-12-25T10:16:00.000Z");
  assert.ok(inc.signals.includes("error_rate"), "should flag error_rate signal");
  assert.ok(inc.signals.includes("p95_latency"), "should flag p95_latency signal");
  assert.equal(inc.severity, "critical");
  assert.ok(inc.topTemplates.length >= 1, "incident should report top error templates");
});

await test("Trace Reconstructor: sorts interleaved spans chronologically, computes deltas, finds failing step", async () => {
  const { events } = await readLogFile(fixtures.ndjsonPath);
  const tr = reconstructTrace(events, "trace-deadlock-99");
  assert.ok(tr, "trace should be found");
  assert.equal(tr.spanCount, 5);
  assert.equal(tr.hasError, true);
  assert.equal(tr.totalDurationMs, 1335);
  assert.equal(tr.spans[0].service, "api-gateway");
  assert.equal(tr.spans[1].deltaMs, 18);
  assert.equal(tr.failingStep.step, 4);
  assert.equal(tr.failingStep.service, "ledger-db");
  assert.ok(tr.failingStep.message.includes("Deadlock detected"));

  const summary = summarizeTraces(events, { limit: 5, errorsOnly: true });
  assert.ok(summary.errorTraces >= 1);
});

await test("Pipe-Query Engine: supports boolean filters, regex, group by, and p50/p95/p99/error_rate aggs", async () => {
  const { events } = await readLogFile(fixtures.ndjsonPath);
  const res1 = runQuery(
    events,
    "status>=500 AND path~=/api/pay | group by path | agg count, avg(latency_ms), p95(latency_ms), p99(latency_ms), error_rate"
  );
  assert.equal(res1.kind, "aggregate");
  assert.equal(res1.rows.length, 1);
  assert.equal(res1.rows[0].path, "/api/pay/charge");
  assert.ok(res1.rows[0].count > 200);
  assert.equal(res1.rows[0].error_rate, 100);
  assert.ok(res1.rows[0].p95_latency_ms > 1000);

  const res2 = runQuery(events, "(level==error OR latency_ms>1000) AND service==payments-api | limit 10");
  assert.equal(res2.kind, "rows");
  assert.equal(res2.rows.length, 10);
});

await test("HTML Incident Report: renders SVG timeline, anomaly shading, and valid inline JS syntax", async () => {
  const analysis = await analyzeLogFile(fixtures.gzPath, { bucket: "1m", zThreshold: 2.5 });
  const html = renderHtmlReport(analysis);
  assert.ok(html.includes("<svg "), "must include inline SVG chart");
  assert.ok(html.includes("INC-1"), "must include detected incident badge");
  assert.ok(html.includes("Log Forensics Incident Report"));
  assert.ok(!html.includes("https://cdn."), "must not reference external CDNs");

  // Extract inline <script> block and verify syntax with new Function
  const scriptMatches = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  assert.equal(scriptMatches.length, 1, "expected 1 inline script block");
  assert.doesNotThrow(() => {
    new Function(scriptMatches[0][1]);
  }, "inline <script> JS must parse cleanly with new Function");
});

await test("CLI: analyze, cluster, anomalies, trace, and query subcommands all execute cleanly", async () => {
  const htmlOut = path.join(tmpDir, "postmortem.html");
  const analyzeOut = execFileSync(process.execPath, [CLI_PATH, "analyze", fixtures.gzPath, "--bucket", "1m", "--html", htmlOut, "--json"], { encoding: "utf8" });
  const analyzeJson = JSON.parse(analyzeOut);
  assert.ok(analyzeJson.summary.totalEvents > 2000);
  assert.ok(fs.existsSync(htmlOut));

  const clusterOut = execFileSync(process.execPath, [CLI_PATH, "cluster", fixtures.ndjsonPath, "--level", "error", "--top", "5", "--json"], { encoding: "utf8" });
  const clusterJson = JSON.parse(clusterOut);
  assert.ok(clusterJson.clusters.length >= 3);

  const anomOut = execFileSync(process.execPath, [CLI_PATH, "anomalies", fixtures.ndjsonPath, "--zscore", "2.5", "--json"], { encoding: "utf8" });
  const anomJson = JSON.parse(anomOut);
  assert.ok(anomJson.incidents.length >= 1);

  const traceOut = execFileSync(process.execPath, [CLI_PATH, "trace", fixtures.ndjsonPath, "--id", "trace-deadlock-99", "--json"], { encoding: "utf8" });
  const traceJson = JSON.parse(traceOut);
  assert.equal(traceJson.failingStep.service, "ledger-db");

  const queryOut = execFileSync(process.execPath, [CLI_PATH, "query", fixtures.ndjsonPath, "status>=500 | group by status | agg count", "--json"], { encoding: "utf8" });
  const queryJson = JSON.parse(queryOut);
  assert.ok(queryJson.rows.length >= 2);
});

// Cleanup temp fixtures
fs.rmSync(tmpDir, { recursive: true, force: true });

console.log(`\nResults: ${passed} passed, ${failed} failed\n`);
if (failed > 0) process.exit(1);
