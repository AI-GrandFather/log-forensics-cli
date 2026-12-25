#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { readLogFile, streamLogFile } from "../src/parsers.mjs";
import { DrainClusterer } from "../src/drain.mjs";
import { bucketizeEvents, detectAnomalies } from "../src/anomaly.mjs";
import { reconstructTrace, summarizeTraces } from "../src/trace.mjs";
import { runQuery, formatTable } from "../src/query.mjs";
import { analyzeLogFile } from "../src/analyzer.mjs";
import { renderHtmlReport } from "../src/report-html.mjs";

const VERSION = "1.1.0";

function printHelp() {
  console.log(`log-forensics v${VERSION} — Zero-Dependency Streaming Log Forensics Engine

Usage:
  log-forensics analyze <file[.gz]> [--bucket 1m] [--zscore 2.5] [--format auto] [--json] [--html incident.html]
  log-forensics cluster <file[.gz]> [--level error] [--top 20] [--sim 0.45] [--json]
  log-forensics anomalies <file[.gz]> [--bucket 1m] [--zscore 2.5] [--window 8] [--json]
  log-forensics trace <file[.gz]> --id <traceId> [--json]
  log-forensics trace <file[.gz]> --list [--errors-only] [--top 15] [--json]
  log-forensics query <file[.gz]> "<expr>" [--json]

Examples:
  log-forensics analyze prod.log.gz --bucket 1m --html postmortem.html
  log-forensics cluster app.ndjson --level error --top 15
  log-forensics anomalies nginx.log --zscore 2.5
  log-forensics trace app.ndjson --id req-88412
  log-forensics query app.ndjson "status>=500 AND path~=/api/pay | group by path | agg count, p95(latency_ms), error_rate"
`);
}

function parseArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      flags.help = true;
    } else if (arg === "-v" || arg === "--version") {
      flags.version = true;
    } else if (arg.startsWith("--")) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next != null && !next.startsWith("--")) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
    } else {
      positionals.push(arg);
    }
  }
  return { positionals, flags };
}

async function main() {
  const { positionals, flags } = parseArgs(process.argv.slice(2));
  if (flags.version) {
    console.log(VERSION);
    return;
  }
  if (flags.help || positionals.length === 0) {
    printHelp();
    return;
  }

  const [cmd, filePath, ...rest] = positionals;
  if (!filePath) {
    throw new Error(`Command "${cmd}" requires a log file path.`);
  }
  if (!fs.existsSync(filePath)) {
    throw new Error(`File not found: ${filePath}`);
  }

  const format = flags.format || "auto";

  if (cmd === "analyze") {
    const analysis = await analyzeLogFile(filePath, {
      bucket: flags.bucket || "1m",
      zThreshold: flags.zscore ? Number(flags.zscore) : 2.5,
      windowSize: flags.window ? Number(flags.window) : 8,
      simThreshold: flags.sim ? Number(flags.sim) : 0.45,
      format,
    });

    if (flags.html) {
      const outPath = path.resolve(String(flags.html));
      fs.writeFileSync(outPath, renderHtmlReport(analysis), "utf8");
      if (!flags.json) console.log(`HTML incident report written to ${outPath}`);
    }

    if (flags.json) {
      console.log(JSON.stringify(analysis, null, 2));
      return;
    }

    const s = analysis.summary;
    console.log(`\n=== Log Forensics Summary: ${filePath} ===`);
    console.log(`Events: ${s.totalEvents} | Errors: ${s.errorEvents} (${s.errorRate}%) | P50/P95/P99: ${s.latency.p50 ?? "-"} / ${s.latency.p95 ?? "-"} / ${s.latency.p99 ?? "-"} ms`);
    console.log(`Time Range: ${s.timeRange.start ?? "n/a"} -> ${s.timeRange.end ?? "n/a"} | Bucket: ${s.bucketSpec}`);
    console.log(`Drain Compression: ${s.drainErrorStats.totalProcessed} error lines -> ${s.drainErrorStats.clusterCount} templates (${s.drainErrorStats.compressionRatio}x)`);
    console.log(`Incident Windows Detected: ${s.incidentCount} | Traces: ${s.totalTraces} (${s.errorTraces} failing)`);

    if (analysis.incidents.length > 0) {
      console.log("\n--- Incident Windows ---");
      for (const inc of analysis.incidents) {
        console.log(`[${inc.id} ${inc.severity.toUpperCase()}] ${inc.startIso} -> ${inc.endIso} | signals=${inc.signals.join(",")} | maxZ=${inc.maxZScore} | peakErr=${inc.peakErrorRate}% | peakP95=${inc.peakP95 ?? "-"}ms`);
      }
    }

    if (analysis.errorClusters.length > 0) {
      console.log("\n--- Top Error Templates ---");
      console.log(formatTable(
        ["id", "count", "sharePct", "template"],
        analysis.errorClusters.slice(0, 10)
      ));
    }
    return;
  }

  if (cmd === "cluster") {
    const drain = new DrainClusterer({ simThreshold: flags.sim ? Number(flags.sim) : 0.45 });
    const levelFilter = flags.level ? String(flags.level).toLowerCase() : null;
    for await (const ev of streamLogFile(filePath, { format })) {
      if (levelFilter && ev.level !== levelFilter) continue;
      drain.add(ev);
    }
    const clusters = drain.getClusters({ top: flags.top ? Number(flags.top) : 20 });
    const payload = { stats: drain.getStats(), clusters };
    if (flags.json) {
      console.log(JSON.stringify(payload, null, 2));
      return;
    }
    console.log(`Processed ${payload.stats.totalProcessed} lines -> ${payload.stats.clusterCount} clusters (${payload.stats.compressionRatio}x compression)\n`);
    console.log(formatTable(["id", "count", "sharePct", "firstSeen", "template"], clusters));
    return;
  }

  if (cmd === "anomalies") {
    const { events } = await readLogFile(filePath, { format });
    const drain = new DrainClusterer();
    for (const ev of events) {
      const c = drain.add(ev);
      if (c) ev._template = c.template;
    }
    const { buckets } = bucketizeEvents(events, flags.bucket || "1m");
    const result = detectAnomalies(buckets, {
      zThreshold: flags.zscore ? Number(flags.zscore) : 2.5,
      windowSize: flags.window ? Number(flags.window) : 8,
    });
    if (flags.json) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }
    if (result.incidents.length === 0) {
      console.log("No anomaly windows detected.");
      return;
    }
    console.log(formatTable(
      ["id", "severity", "startIso", "endIso", "maxZScore", "peakErrorRate", "peakP95", "signals"],
      result.incidents.map((i) => ({ ...i, signals: i.signals.join(",") }))
    ));
    return;
  }

  if (cmd === "trace") {
    const { events } = await readLogFile(filePath, { format });
    if (flags.list || !flags.id) {
      const summary = summarizeTraces(events, {
        limit: flags.top ? Number(flags.top) : 15,
        errorsOnly: Boolean(flags["errors-only"]),
      });
      if (flags.json) {
        console.log(JSON.stringify(summary, null, 2));
        return;
      }
      console.log(`Found ${summary.totalTraces} traces (${summary.errorTraces} failing)\n`);
      console.log(formatTable(
        ["traceId", "hasError", "spanCount", "totalDurationMs", "services"],
        summary.traces.map((t) => ({ ...t, services: t.services.join(",") }))
      ));
      return;
    }
    const trace = reconstructTrace(events, String(flags.id));
    if (!trace) {
      console.error(`Trace "${flags.id}" not found.`);
      process.exitCode = 1;
      return;
    }
    if (flags.json) {
      console.log(JSON.stringify(trace, null, 2));
      return;
    }
    console.log(`Trace ${trace.traceId} | ${trace.spanCount} spans | duration=${trace.totalDurationMs ?? "-"}ms | status=${trace.hasError ? "FAILED" : "OK"}`);
    if (trace.failingStep) {
      console.log(`Failing Step #${trace.failingStep.step} (${trace.failingStep.service}): ${trace.failingStep.message}`);
    }
    console.log("");
    console.log(formatTable(["step", "deltaMs", "level", "service", "status", "message"], trace.spans));
    return;
  }

  if (cmd === "query") {
    const expr = rest.join(" ");
    if (!expr) throw new Error('query requires an expression, e.g. log-forensics query app.log "status>=500"');
    const { events } = await readLogFile(filePath, { format });
    const res = runQuery(events, expr);
    if (flags.json) {
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    console.log(`Matched ${res.matchedCount} / ${res.totalCount} events\n`);
    console.log(formatTable(res.columns, res.rows));
    return;
  }

  throw new Error(`Unknown command "${cmd}". Run with --help for usage.`);
}

main().catch((err) => {
  console.error("Error:", err.message);
  process.exitCode = 1;
});
