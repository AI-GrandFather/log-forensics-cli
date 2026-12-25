// End-to-End Forensic Analysis Orchestrator
import { readLogFile } from "./parsers.mjs";
import { DrainClusterer } from "./drain.mjs";
import { bucketizeEvents, detectAnomalies, computePercentile } from "./anomaly.mjs";
import { summarizeTraces } from "./trace.mjs";

export async function analyzeLogFile(filePath, options = {}) {
  const bucketSpec = options.bucket ?? "1m";
  const zThreshold = options.zThreshold ?? 2.5;
  const windowSize = options.windowSize ?? 8;
  const simThreshold = options.simThreshold ?? 0.45;
  const format = options.format ?? "auto";
  const maxSampleLogs = options.maxSampleLogs ?? 400;

  const { events, meta } = await readLogFile(filePath, { format });

  const allDrain = new DrainClusterer({ simThreshold });
  const errorDrain = new DrainClusterer({ simThreshold });

  const levelCounts = { trace: 0, debug: 0, info: 0, warn: 0, error: 0, fatal: 0 };
  const statusBuckets = { "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0 };
  const latencies = [];
  const endpointMap = new Map();
  let errorEvents = 0;

  for (const ev of events) {
    levelCounts[ev.level] = (levelCounts[ev.level] || 0) + 1;
    if (ev.status != null) {
      if (ev.status >= 500) statusBuckets["5xx"] += 1;
      else if (ev.status >= 400) statusBuckets["4xx"] += 1;
      else if (ev.status >= 300) statusBuckets["3xx"] += 1;
      else if (ev.status >= 200) statusBuckets["2xx"] += 1;
    }

    const isErr = ev.level === "error" || ev.level === "fatal" || (ev.status != null && ev.status >= 500);
    const cluster = allDrain.add(ev);
    if (cluster) ev._template = cluster.template;
    if (isErr) {
      errorEvents += 1;
      errorDrain.add(ev);
    }

    if (typeof ev.latency_ms === "number" && Number.isFinite(ev.latency_ms)) {
      latencies.push(ev.latency_ms);
    }

    if (ev.path) {
      const key = ev.method ? `${ev.method} ${ev.path}` : ev.path;
      let ep = endpointMap.get(key);
      if (!ep) {
        ep = { endpoint: key, count: 0, errorCount: 0, latencies: [] };
        endpointMap.set(key, ep);
      }
      ep.count += 1;
      if (isErr) ep.errorCount += 1;
      if (typeof ev.latency_ms === "number" && Number.isFinite(ev.latency_ms)) {
        ep.latencies.push(ev.latency_ms);
      }
    }
  }

  latencies.sort((a, b) => a - b);

  const { bucketMs, buckets } = bucketizeEvents(events, bucketSpec);
  const { annotatedBuckets, incidents } = detectAnomalies(buckets, { zThreshold, windowSize });

  const endpoints = [...endpointMap.values()]
    .map((ep) => {
      ep.latencies.sort((a, b) => a - b);
      return {
        endpoint: ep.endpoint,
        count: ep.count,
        errorCount: ep.errorCount,
        errorRate: Number(((ep.errorCount / ep.count) * 100).toFixed(2)),
        p50: ep.latencies.length ? Number(computePercentile(ep.latencies, 50).toFixed(2)) : null,
        p95: ep.latencies.length ? Number(computePercentile(ep.latencies, 95).toFixed(2)) : null,
        p99: ep.latencies.length ? Number(computePercentile(ep.latencies, 99).toFixed(2)) : null,
      };
    })
    .sort((a, b) => (b.p95 ?? 0) - (a.p95 ?? 0) || b.errorCount - a.errorCount)
    .slice(0, 20);

  const traceSummary = summarizeTraces(events, { limit: 15 });

  // Sample logs prioritizing errors and anomalous events for interactive HTML explorer
  const sampleLogs = [];
  const errSample = events.filter((e) => e.level === "error" || e.level === "fatal" || (e.status != null && e.status >= 500));
  const otherSample = events.filter((e) => !(e.level === "error" || e.level === "fatal" || (e.status != null && e.status >= 500)));
  const errQuota = Math.min(errSample.length, Math.floor(maxSampleLogs * 0.65));
  const otherQuota = Math.min(otherSample.length, maxSampleLogs - errQuota);

  const pickEvenly = (arr, n) => {
    if (arr.length <= n) return arr;
    const out = [];
    const step = arr.length / n;
    for (let i = 0; i < n; i++) out.push(arr[Math.floor(i * step)]);
    return out;
  };

  for (const e of [...pickEvenly(errSample, errQuota), ...pickEvenly(otherSample, otherQuota)]) {
    sampleLogs.push({
      lineNo: e.lineNo,
      timestamp: e.timestamp,
      level: e.level,
      service: e.service,
      status: e.status,
      latency_ms: e.latency_ms,
      path: e.path,
      traceId: e.traceId,
      template: e._template ?? null,
      message: e.message,
    });
  }
  sampleLogs.sort((a, b) => a.lineNo - b.lineNo);

  const firstTs = annotatedBuckets.length ? annotatedBuckets[0].startIso : null;
  const lastTs = annotatedBuckets.length ? annotatedBuckets[annotatedBuckets.length - 1].endIso : null;

  return {
    meta,
    summary: {
      totalEvents: events.length,
      errorEvents,
      errorRate: events.length ? Number(((errorEvents / events.length) * 100).toFixed(2)) : 0,
      timeRange: { start: firstTs, end: lastTs },
      bucketSpec,
      bucketMs,
      levelCounts,
      statusBuckets,
      latency: {
        samples: latencies.length,
        p50: latencies.length ? Number(computePercentile(latencies, 50).toFixed(2)) : null,
        p95: latencies.length ? Number(computePercentile(latencies, 95).toFixed(2)) : null,
        p99: latencies.length ? Number(computePercentile(latencies, 99).toFixed(2)) : null,
      },
      drainAllStats: allDrain.getStats(),
      drainErrorStats: errorDrain.getStats(),
      incidentCount: incidents.length,
      totalTraces: traceSummary.totalTraces,
      errorTraces: traceSummary.errorTraces,
    },
    incidents,
    buckets: annotatedBuckets,
    errorClusters: errorDrain.getClusters({ top: 30 }),
    allClusters: allDrain.getClusters({ top: 30 }),
    endpoints,
    traces: traceSummary.traces,
    sampleLogs,
  };
}
