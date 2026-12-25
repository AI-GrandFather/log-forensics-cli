// Time-Series Bucketizer & Rolling Z-Score + EWMA Anomaly / Spike Detector

const UNIT_MS = {
  s: 1000,
  m: 60_000,
  h: 3_600_000,
  d: 86_400_000,
};

export function parseBucketDuration(spec = "1m") {
  if (typeof spec === "number" && spec > 0) return spec;
  const m = String(spec).trim().match(/^(\d+)([smhd])$/i);
  if (!m) {
    throw new Error(`Invalid bucket duration "${spec}". Expected formats like 10s, 1m, 5m, 15m, 1h.`);
  }
  return Number(m[1]) * UNIT_MS[m[2].toLowerCase()];
}

export function computePercentile(sortedValues, p) {
  if (!sortedValues || sortedValues.length === 0) return null;
  if (sortedValues.length === 1) return sortedValues[0];
  const idx = (p / 100) * (sortedValues.length - 1);
  const lo = Math.floor(idx);
  const hi = Math.ceil(idx);
  if (lo === hi) return sortedValues[lo];
  const frac = idx - lo;
  return sortedValues[lo] + frac * (sortedValues[hi] - sortedValues[lo]);
}

export function bucketizeEvents(events, bucketSpec = "1m") {
  const bucketMs = parseBucketDuration(bucketSpec);
  const timed = events.filter((e) => typeof e.ts === "number" && Number.isFinite(e.ts));
  if (timed.length === 0) {
    return { bucketMs, bucketSpec: String(bucketSpec), buckets: [] };
  }

  let minTs = Infinity;
  let maxTs = -Infinity;
  for (const e of timed) {
    if (e.ts < minTs) minTs = e.ts;
    if (e.ts > maxTs) maxTs = e.ts;
  }

  const startFloor = Math.floor(minTs / bucketMs) * bucketMs;
  const endFloor = Math.floor(maxTs / bucketMs) * bucketMs;
  const spanBuckets = Math.floor((endFloor - startFloor) / bucketMs) + 1;
  const fillGaps = spanBuckets <= 5000;

  const map = new Map();
  if (fillGaps) {
    for (let ts = startFloor; ts <= endFloor; ts += bucketMs) {
      map.set(ts, {
        startTs: ts,
        endTs: ts + bucketMs,
        count: 0,
        errorCount: 0,
        warnCount: 0,
        latencies: [],
        templateCounts: new Map(),
      });
    }
  }

  for (const e of timed) {
    const bTs = Math.floor(e.ts / bucketMs) * bucketMs;
    let b = map.get(bTs);
    if (!b) {
      b = {
        startTs: bTs,
        endTs: bTs + bucketMs,
        count: 0,
        errorCount: 0,
        warnCount: 0,
        latencies: [],
        templateCounts: new Map(),
      };
      map.set(bTs, b);
    }
    b.count += 1;
    const isErr = e.level === "error" || e.level === "fatal" || (e.status != null && e.status >= 500);
    if (isErr) {
      b.errorCount += 1;
      const tpl = e._template ?? e.message;
      if (tpl) b.templateCounts.set(tpl, (b.templateCounts.get(tpl) || 0) + 1);
    } else if (e.level === "warn" || (e.status != null && e.status >= 400)) {
      b.warnCount += 1;
    }
    if (typeof e.latency_ms === "number" && Number.isFinite(e.latency_ms)) {
      b.latencies.push(e.latency_ms);
    }
  }

  const bucketSec = bucketMs / 1000;
  const sortedKeys = [...map.keys()].sort((a, b) => a - b);
  const buckets = sortedKeys.map((k) => {
    const b = map.get(k);
    b.latencies.sort((a, c) => a - c);
    const latSum = b.latencies.reduce((acc, v) => acc + v, 0);
    const topTemplates = [...b.templateCounts.entries()]
      .sort((a, c) => c[1] - a[1])
      .slice(0, 5)
      .map(([template, count]) => ({ template, count }));

    return {
      startTs: b.startTs,
      endTs: b.endTs,
      startIso: new Date(b.startTs).toISOString(),
      endIso: new Date(b.endTs).toISOString(),
      count: b.count,
      rps: Number((b.count / bucketSec).toFixed(3)),
      errorCount: b.errorCount,
      warnCount: b.warnCount,
      errorRate: b.count > 0 ? Number(((b.errorCount / b.count) * 100).toFixed(2)) : 0,
      latencyCount: b.latencies.length,
      p50: b.latencies.length ? Number(computePercentile(b.latencies, 50).toFixed(2)) : null,
      p95: b.latencies.length ? Number(computePercentile(b.latencies, 95).toFixed(2)) : null,
      p99: b.latencies.length ? Number(computePercentile(b.latencies, 99).toFixed(2)) : null,
      avgLatency: b.latencies.length ? Number((latSum / b.latencies.length).toFixed(2)) : null,
      maxLatency: b.latencies.length ? Number(b.latencies[b.latencies.length - 1].toFixed(2)) : null,
      topTemplates,
    };
  });

  return { bucketMs, bucketSpec: String(bucketSpec), buckets };
}

function meanAndStd(values) {
  if (values.length === 0) return { mean: 0, std: 0 };
  const mean = values.reduce((a, b) => a + b, 0) / values.length;
  const variance = values.reduce((acc, v) => acc + (v - mean) ** 2, 0) / values.length;
  return { mean, std: Math.sqrt(variance) };
}

function scoreSeries(values, { windowSize, ewmaAlpha, minBaseline, floorStd, minAbsoluteJump }) {
  const n = values.length;
  const scores = new Array(n);
  let ewma = null;
  let ewmaVar = 0;
  // Keep a clean baseline ring buffer (excludes extreme spikes so long incidents don't poison the baseline!)
  const cleanHistory = [];

  for (let i = 0; i < n; i++) {
    const val = values[i];
    if (val == null || !Number.isFinite(val)) {
      scores[i] = { z: 0, ewmaZ: 0, ewma: ewma ?? 0, baselineMean: 0 };
      continue;
    }

    if (cleanHistory.length < minBaseline) {
      cleanHistory.push(val);
      ewma = ewma == null ? val : ewmaAlpha * val + (1 - ewmaAlpha) * ewma;
      scores[i] = { z: 0, ewmaZ: 0, ewma, baselineMean: ewma };
      continue;
    }

    const windowSlice = cleanHistory.slice(-windowSize);
    const { mean, std } = meanAndStd(windowSlice);
    const effStd = Math.max(std, floorStd);
    const diff = val - mean;
    const z = diff > minAbsoluteJump ? diff / effStd : 0;

    const ewmaStd = Math.max(Math.sqrt(ewmaVar), floorStd);
    const ewmaDiff = val - ewma;
    const ewmaZ = ewmaDiff > minAbsoluteJump ? ewmaDiff / ewmaStd : 0;

    scores[i] = {
      z: Number(z.toFixed(2)),
      ewmaZ: Number(ewmaZ.toFixed(2)),
      ewma: Number(ewma.toFixed(2)),
      baselineMean: Number(mean.toFixed(2)),
    };

    // Only feed non-extreme points into the clean baseline so sustained spikes stay detected
    if (z < 3.0) {
      cleanHistory.push(val);
      const nextEwma = ewmaAlpha * val + (1 - ewmaAlpha) * ewma;
      ewmaVar = (1 - ewmaAlpha) * (ewmaVar + ewmaAlpha * (val - ewma) ** 2);
      ewma = nextEwma;
    }
  }
  return scores;
}

export function detectAnomalies(buckets, options = {}) {
  const zThreshold = options.zThreshold ?? 2.5;
  const windowSize = options.windowSize ?? 8;
  const ewmaAlpha = options.ewmaAlpha ?? 0.3;
  const minBaseline = options.minBaseline ?? 3;

  if (!buckets || buckets.length === 0) {
    return { annotatedBuckets: [], incidents: [] };
  }

  const errSeries = buckets.map((b) => b.errorRate);
  const p95Series = buckets.map((b) => b.p95);
  const rpsSeries = buckets.map((b) => b.rps);

  const errScores = scoreSeries(errSeries, {
    windowSize, ewmaAlpha, minBaseline, floorStd: 1.5, minAbsoluteJump: 3.0,
  });
  const p95Scores = scoreSeries(p95Series, {
    windowSize, ewmaAlpha, minBaseline, floorStd: 25, minAbsoluteJump: 50,
  });
  const rpsScores = scoreSeries(rpsSeries, {
    windowSize, ewmaAlpha, minBaseline, floorStd: 0.5, minAbsoluteJump: 1.0,
  });

  const annotatedBuckets = buckets.map((b, i) => {
    const signals = [];
    const ez = Math.max(errScores[i].z, errScores[i].ewmaZ);
    const pz = Math.max(p95Scores[i].z, p95Scores[i].ewmaZ);
    const rz = Math.max(rpsScores[i].z, rpsScores[i].ewmaZ);

    if (ez >= zThreshold && b.errorCount >= 2) signals.push("error_rate");
    if (pz >= zThreshold && b.latencyCount >= 2) signals.push("p95_latency");
    if (rz >= zThreshold + 1.0 && b.count >= 5) signals.push("rps_spike");

    const maxZ = Number(Math.max(ez, pz, rz).toFixed(2));
    return {
      ...b,
      zErrorRate: errScores[i].z,
      ewmaErrorRate: errScores[i].ewma,
      zP95: p95Scores[i].z,
      ewmaP95: p95Scores[i].ewma,
      zRps: rpsScores[i].z,
      maxZScore: maxZ,
      signals,
      isAnomaly: signals.length > 0,
    };
  });

  // Merge consecutive anomalous buckets into incident windows
  const incidents = [];
  let current = null;

  for (let i = 0; i < annotatedBuckets.length; i++) {
    const b = annotatedBuckets[i];
    if (b.isAnomaly) {
      if (!current) {
        current = {
          indices: [i],
          buckets: [b],
          signals: new Set(b.signals),
          templateCounts: new Map(),
        };
      } else {
        current.indices.push(i);
        current.buckets.push(b);
        for (const s of b.signals) current.signals.add(s);
      }
      for (const t of b.topTemplates) {
        current.templateCounts.set(t.template, (current.templateCounts.get(t.template) || 0) + t.count);
      }
    } else if (current) {
      incidents.push(finalizeIncident(current, incidents.length + 1));
      current = null;
    }
  }
  if (current) {
    incidents.push(finalizeIncident(current, incidents.length + 1));
  }

  return { annotatedBuckets, incidents };
}

function finalizeIncident(group, idx) {
  const first = group.buckets[0];
  const last = group.buckets[group.buckets.length - 1];
  let peakBucket = first;
  let peakErrorRate = 0;
  let peakP95 = 0;
  let peakRps = 0;
  let totalErrors = 0;
  let totalEvents = 0;

  for (const b of group.buckets) {
    if (b.maxZScore > peakBucket.maxZScore) peakBucket = b;
    if (b.errorRate > peakErrorRate) peakErrorRate = b.errorRate;
    if (b.p95 != null && b.p95 > peakP95) peakP95 = b.p95;
    if (b.rps > peakRps) peakRps = b.rps;
    totalErrors += b.errorCount;
    totalEvents += b.count;
  }

  const maxZ = peakBucket.maxZScore;
  const severity = maxZ >= 6 || peakErrorRate >= 25 ? "critical" : maxZ >= 4 || peakErrorRate >= 10 ? "high" : "medium";
  const topTemplates = [...group.templateCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([template, count]) => ({ template, count }));

  return {
    id: `INC-${idx}`,
    startTs: first.startTs,
    endTs: last.endTs,
    startIso: first.startIso,
    endIso: last.endIso,
    durationMs: last.endTs - first.startTs,
    peakTs: peakBucket.startTs,
    peakIso: peakBucket.startIso,
    severity,
    signals: [...group.signals],
    maxZScore: maxZ,
    peakErrorRate,
    peakP95: peakP95 || null,
    peakRps,
    totalEvents,
    totalErrors,
    bucketCount: group.buckets.length,
    bucketIndices: group.indices,
    topTemplates,
  };
}
