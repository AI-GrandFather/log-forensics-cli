// Distributed Request / Trace Reconstructor

function isErrorEvent(ev) {
  return ev.level === "error" || ev.level === "fatal" || (ev.status != null && ev.status >= 500);
}

export function reconstructTrace(events, traceId) {
  if (!traceId) {
    throw new Error("traceId is required");
  }
  const needle = String(traceId).trim();
  let matched = events.filter((e) => e.traceId === needle);

  // Prefix fallback if exact match found nothing and prefix is unique
  if (matched.length === 0) {
    const prefixMatches = events.filter((e) => e.traceId && e.traceId.startsWith(needle));
    const uniqueIds = new Set(prefixMatches.map((e) => e.traceId));
    if (uniqueIds.size === 1) {
      matched = prefixMatches;
    }
  }

  if (matched.length === 0) {
    return null;
  }

  const sorted = matched.slice().sort((a, b) => {
    const ta = a.ts ?? 0;
    const tb = b.ts ?? 0;
    if (ta !== tb) return ta - tb;
    return a.lineNo - b.lineNo;
  });

  const startTs = sorted.find((e) => e.ts != null)?.ts ?? null;
  const endTs = [...sorted].reverse().find((e) => e.ts != null)?.ts ?? null;
  let prevTs = startTs;
  let failingStep = null;
  const services = new Set();

  const spans = sorted.map((ev, idx) => {
    if (ev.service) services.add(ev.service);
    const deltaMs = ev.ts != null && prevTs != null ? Math.max(0, ev.ts - prevTs) : 0;
    const elapsedMs = ev.ts != null && startTs != null ? Math.max(0, ev.ts - startTs) : 0;
    if (ev.ts != null) prevTs = ev.ts;
    const isError = isErrorEvent(ev);

    const span = {
      step: idx + 1,
      lineNo: ev.lineNo,
      timestamp: ev.timestamp,
      ts: ev.ts,
      service: ev.service ?? "unknown",
      level: ev.level,
      method: ev.method,
      path: ev.path,
      status: ev.status,
      latency_ms: ev.latency_ms,
      deltaMs,
      elapsedMs,
      isError,
      message: ev.message,
    };

    if (isError && !failingStep) {
      failingStep = span;
    }
    return span;
  });

  const totalDurationMs = startTs != null && endTs != null ? Math.max(0, endTs - startTs) : null;
  const errorCount = spans.filter((s) => s.isError).length;

  return {
    traceId: sorted[0].traceId,
    spanCount: spans.length,
    errorCount,
    hasError: errorCount > 0,
    startIso: startTs != null ? new Date(startTs).toISOString() : null,
    endIso: endTs != null ? new Date(endTs).toISOString() : null,
    totalDurationMs,
    services: [...services],
    failingStep,
    spans,
  };
}

export function summarizeTraces(events, options = {}) {
  const limit = options.limit ?? 20;
  const errorsOnly = options.errorsOnly ?? false;
  const byId = new Map();

  for (const ev of events) {
    if (!ev.traceId) continue;
    let list = byId.get(ev.traceId);
    if (!list) {
      list = [];
      byId.set(ev.traceId, list);
    }
    list.push(ev);
  }

  const traces = [];
  for (const [traceId, list] of byId.entries()) {
    const reconstructed = reconstructTrace(list, traceId);
    if (!reconstructed) continue;
    if (errorsOnly && !reconstructed.hasError) continue;
    traces.push(reconstructed);
  }

  traces.sort((a, b) => {
    if (a.hasError !== b.hasError) return a.hasError ? -1 : 1;
    const da = a.totalDurationMs ?? 0;
    const db = b.totalDurationMs ?? 0;
    if (db !== da) return db - da;
    return b.spanCount - a.spanCount;
  });

  return {
    totalTraces: byId.size,
    errorTraces: traces.filter((t) => t.hasError).length,
    traces: traces.slice(0, limit),
  };
}
