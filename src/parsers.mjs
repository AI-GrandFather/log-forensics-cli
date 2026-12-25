import fs from "node:fs";
import readline from "node:readline";
import zlib from "node:zlib";

const MONTHS = {
  Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5,
  Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11,
};

const LEVEL_ALIASES = new Map([
  ["trace", "trace"], ["trc", "trace"], ["verbose", "trace"],
  ["debug", "debug"], ["dbg", "debug"],
  ["info", "info"], ["inf", "info"], ["information", "info"], ["notice", "info"],
  ["warn", "warn"], ["wrn", "warn"], ["warning", "warn"],
  ["error", "error"], ["err", "error"], ["severe", "error"], ["crit", "error"], ["critical", "error"], ["alert", "error"],
  ["fatal", "fatal"], ["ftl", "fatal"], ["emerg", "fatal"], ["emergency", "fatal"], ["panic", "fatal"],
]);

const SYSLOG_SEVERITY = [
  "fatal", // 0 Emergency
  "error", // 1 Alert
  "error", // 2 Critical
  "error", // 3 Error
  "warn",  // 4 Warning
  "info",  // 5 Notice
  "info",  // 6 Informational
  "debug", // 7 Debug
];

export function normalizeLevel(raw, status = null) {
  if (typeof raw === "number") {
    if (raw >= 60) return "fatal";
    if (raw >= 50) return "error";
    if (raw >= 40) return "warn";
    if (raw >= 30) return "info";
    if (raw >= 20) return "debug";
    return "trace";
  }
  if (typeof raw === "string" && raw.trim()) {
    const mapped = LEVEL_ALIASES.get(raw.trim().toLowerCase());
    if (mapped) return mapped;
  }
  if (typeof status === "number") {
    if (status >= 500) return "error";
    if (status >= 400) return "warn";
  }
  return "info";
}

export function parseTimestamp(value) {
  if (value == null) return null;
  if (typeof value === "number" && Number.isFinite(value)) {
    if (value > 1e15) return Math.floor(value / 1e6); // nanoseconds
    if (value > 1e12) return Math.floor(value);       // milliseconds
    if (value > 1e9) return Math.floor(value * 1000); // seconds
    return null;
  }
  if (typeof value !== "string") return null;
  const s = value.trim();
  if (!s) return null;

  // Numeric string epoch
  if (/^\d{10,19}(\.\d+)?$/.test(s)) {
    return parseTimestamp(Number(s));
  }

  // Nginx / Apache: 25/Dec/2026:10:15:02 +0000
  const nginxMatch = s.match(
    /^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\s*([+-]\d{4}|Z)?$/
  );
  if (nginxMatch) {
    const [, dd, mon, yyyy, hh, mm, ss, frac, tz] = nginxMatch;
    const monthIdx = MONTHS[mon];
    if (monthIdx !== undefined) {
      const ms = frac ? Number(frac.slice(0, 3).padEnd(3, "0")) : 0;
      let utc = Date.UTC(Number(yyyy), monthIdx, Number(dd), Number(hh), Number(mm), Number(ss), ms);
      if (tz && tz !== "Z") {
        const sign = tz[0] === "-" ? -1 : 1;
        const offH = Number(tz.slice(1, 3));
        const offM = Number(tz.slice(3, 5));
        utc -= sign * (offH * 60 + offM) * 60_000;
      }
      return utc;
    }
  }

  // Space-separated or comma-ms ISO-like: 2026-12-25 10:12:01,234
  const normalized = s.replace(/^(\d{4})\/(\d{2})\/(\d{2})/, "$1-$2-$3")
    .replace(/^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})/, "$1T$2")
    .replace(/,(\d{1,6})/, ".$1");
  const parsed = Date.parse(normalized);
  if (!Number.isNaN(parsed)) return parsed;

  // Syslog RFC 3164: Dec 25 10:12:01
  const syslogMatch = s.match(/^([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$/);
  if (syslogMatch) {
    const [, mon, dd, hh, mm, ss] = syslogMatch;
    const monthIdx = MONTHS[mon];
    if (monthIdx !== undefined) {
      const year = new Date().getUTCFullYear();
      return Date.UTC(year, monthIdx, Number(dd), Number(hh), Number(mm), Number(ss));
    }
  }

  return null;
}

function toNumber(v) {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string" && v.trim() !== "") {
    const n = Number(v);
    if (Number.isFinite(n)) return n;
  }
  return null;
}

function extractInlineKV(text) {
  const kv = {};
  const re = /(?:\[|\b)([a-zA-Z_][a-zA-Z0-9_.-]{1,24})=([^\s\],;"]+|"[^"]*")/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const key = m[1].toLowerCase();
    const val = m[2].startsWith('"') && m[2].endsWith('"') ? m[2].slice(1, -1) : m[2];
    kv[key] = val;
  }
  return kv;
}

function parseLatencyMs(val) {
  if (val == null) return null;
  if (typeof val === "number" && Number.isFinite(val)) return val;
  if (typeof val !== "string") return null;
  const s = val.trim().toLowerCase();
  const msMatch = s.match(/^([0-9]+(?:\.[0-9]+)?)ms$/);
  if (msMatch) return Number(msMatch[1]);
  const sMatch = s.match(/^([0-9]+(?:\.[0-9]+)?)s$/);
  if (sMatch) return Number(sMatch[1]) * 1000;
  const n = Number(s);
  return Number.isFinite(n) ? n : null;
}

function stripQuery(path) {
  if (typeof path !== "string") return null;
  const idx = path.indexOf("?");
  return idx >= 0 ? path.slice(0, idx) : path;
}

export function parseNdjsonLine(line, lineNo) {
  const trimmed = line.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) return null;
  let obj;
  try {
    obj = JSON.parse(trimmed);
  } catch {
    return null;
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;

  const tsRaw = obj.timestamp ?? obj.time ?? obj.ts ?? obj["@timestamp"] ?? obj.date ?? obj.datetime ?? null;
  const ts = parseTimestamp(tsRaw);
  const status = toNumber(obj.status ?? obj.statusCode ?? obj.status_code ?? obj.http_status ?? obj.res?.statusCode);
  const level = normalizeLevel(obj.level ?? obj.severity ?? obj.lvl ?? obj.log_level, status);
  const rawMsg = obj.msg ?? obj.message ?? obj.error ?? obj.err?.message ?? obj.event ?? "";
  const message = typeof rawMsg === "string" ? rawMsg : JSON.stringify(rawMsg);

  let latency_ms = parseLatencyMs(
    obj.latency_ms ?? obj.latencyMs ?? obj.duration_ms ?? obj.durationMs ??
    obj.responseTime ?? obj.response_time_ms ?? obj.elapsed_ms ?? obj.duration ?? obj.latency
  );
  if (latency_ms == null && obj.request_time != null) {
    const rt = toNumber(obj.request_time);
    if (rt != null) latency_ms = rt < 60 ? rt * 1000 : rt;
  }

  const rawPath = obj.path ?? obj.url ?? obj.route ?? obj.endpoint ?? obj.req?.url ?? null;
  const path = typeof rawPath === "string" ? stripQuery(rawPath) : null;
  const method = (obj.method ?? obj.http_method ?? obj.req?.method ?? null);
  const traceId = obj.traceId ?? obj.trace_id ?? obj.requestId ?? obj.request_id ?? obj.req_id ?? obj.correlation_id ?? obj.correlationId ?? obj.x_request_id ?? null;
  const service = obj.service ?? obj.app ?? obj.component ?? obj.logger ?? obj.name ?? null;
  const host = obj.host ?? obj.hostname ?? obj.pod ?? null;
  const ip = obj.ip ?? obj.client_ip ?? obj.remote_addr ?? obj.remoteAddr ?? null;
  const bytes = toNumber(obj.bytes ?? obj.size ?? obj.res_bytes ?? obj.content_length);
  const userAgent = obj.userAgent ?? obj.user_agent ?? obj.ua ?? null;

  return {
    lineNo,
    raw: line,
    format: "ndjson",
    ts,
    timestamp: ts != null ? new Date(ts).toISOString() : null,
    level,
    message: message || (method && path ? `${method} ${path} ${status ?? ""}`.trim() : trimmed),
    service: service != null ? String(service) : null,
    host: host != null ? String(host) : null,
    method: method != null ? String(method).toUpperCase() : null,
    path,
    status,
    latency_ms,
    bytes,
    ip: ip != null ? String(ip) : null,
    traceId: traceId != null ? String(traceId) : null,
    userAgent: userAgent != null ? String(userAgent) : null,
    fields: obj,
  };
}

// Nginx / Apache Combined (+ optional upstream/request time & trailing key=value fields)
const NGINX_RE = /^(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^\s"]+)\s+([^"]+)"\s+(\d{3})\s+(\d+|-)\s*(?:"([^"]*)"\s+"([^"]*)")?(.*)$/;

export function parseNginxLine(line, lineNo) {
  const m = line.match(NGINX_RE);
  if (!m) return null;
  const [, ip, , user, rawTs, method, rawPath, proto, statusStr, bytesStr, referer, userAgent, rest] = m;
  const ts = parseTimestamp(rawTs);
  const status = Number(statusStr);
  const bytes = bytesStr === "-" ? 0 : Number(bytesStr);
  const path = stripQuery(rawPath);
  const kv = rest ? extractInlineKV(rest) : {};

  let latency_ms = null;
  if (kv.latency_ms || kv.duration_ms) {
    latency_ms = parseLatencyMs(kv.latency_ms ?? kv.duration_ms);
  } else if (kv.rt || kv.request_time || kv.urt || kv.upstream_response_time) {
    const rawRt = kv.rt ?? kv.request_time ?? kv.urt ?? kv.upstream_response_time;
    const n = toNumber(rawRt);
    if (n != null) latency_ms = n * 1000;
  } else if (rest) {
    const numMatch = rest.trim().match(/^(\d+(?:\.\d+)?)$/);
    if (numMatch) {
      const n = Number(numMatch[1]);
      latency_ms = n < 120 ? n * 1000 : n;
    }
  }

  const traceId = kv.trace_id ?? kv.traceid ?? kv.req_id ?? kv.request_id ?? kv.req ?? null;
  const level = normalizeLevel(null, status);
  const message = `${method} ${path} -> ${status}${latency_ms != null ? ` (${Math.round(latency_ms)}ms)` : ""}`;

  return {
    lineNo,
    raw: line,
    format: "nginx",
    ts,
    timestamp: ts != null ? new Date(ts).toISOString() : null,
    level,
    message,
    service: kv.service ?? "nginx",
    host: kv.host ?? null,
    method,
    path,
    status,
    latency_ms,
    bytes,
    ip,
    traceId,
    userAgent: userAgent || null,
    fields: { user, proto, rawPath, referer: referer || null, ...kv },
  };
}

// Syslog RFC 5424: <PRI>VER TIMESTAMP HOST APP PROCID MSGID SD MSG
const SYSLOG_5424_RE = /^<(\d{1,3})>(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\-|\[[^\]]+\](?:\[[^\]]+\])*)\s*(.*)$/;
// Syslog RFC 3164: [<PRI>]Mon DD HH:MM:SS HOST TAG[PID]: MSG
const SYSLOG_3164_RE = /^(?:<(\d{1,3})>)?([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([a-zA-Z0-9_./-]+)(?:\[(\d+)\])?:\s*(.*)$/;

export function parseSyslogLine(line, lineNo) {
  let m = line.match(SYSLOG_5424_RE);
  if (m) {
    const [, priStr, version, rawTs, host, app, procId, msgId, sd, msg] = m;
    const pri = Number(priStr);
    const sev = pri & 7;
    const facility = pri >> 3;
    const ts = rawTs === "-" ? null : parseTimestamp(rawTs);
    const kv = extractInlineKV(msg);
    const status = toNumber(kv.status ?? kv.code);
    const latency_ms = parseLatencyMs(kv.latency_ms ?? kv.duration_ms ?? kv.latency ?? kv.duration);
    const traceId = kv.trace_id ?? kv.traceid ?? kv.req_id ?? kv.request_id ?? kv.req ?? null;
    const level = normalizeLevel(kv.level ?? SYSLOG_SEVERITY[sev] ?? "info", status);

    return {
      lineNo,
      raw: line,
      format: "syslog",
      ts,
      timestamp: ts != null ? new Date(ts).toISOString() : null,
      level,
      message: msg.trim(),
      service: app === "-" ? null : app,
      host: host === "-" ? null : host,
      method: kv.method ? kv.method.toUpperCase() : null,
      path: kv.path ? stripQuery(kv.path) : null,
      status,
      latency_ms,
      bytes: toNumber(kv.bytes),
      ip: kv.ip ?? null,
      traceId,
      userAgent: null,
      fields: { rfc: 5424, version, facility, severity: sev, procId, msgId, sd, ...kv },
    };
  }

  m = line.match(SYSLOG_3164_RE);
  if (m) {
    const [, priStr, rawTs, host, app, pid, msg] = m;
    const pri = priStr != null ? Number(priStr) : null;
    const sev = pri != null ? (pri & 7) : null;
    const ts = parseTimestamp(rawTs);
    const kv = extractInlineKV(msg);
    const status = toNumber(kv.status ?? kv.code);
    const latency_ms = parseLatencyMs(kv.latency_ms ?? kv.duration_ms ?? kv.latency ?? kv.duration);
    const traceId = kv.trace_id ?? kv.traceid ?? kv.req_id ?? kv.request_id ?? kv.req ?? null;
    let inferredLevel = sev != null ? SYSLOG_SEVERITY[sev] : null;
    if (!inferredLevel) {
      if (/\b(fatal|panic|emerg)\b/i.test(msg)) inferredLevel = "fatal";
      else if (/\b(error|failed|exception|timeout|refused|oom|out of memory)\b/i.test(msg)) inferredLevel = "error";
      else if (/\b(warn|warning|retry|degraded)\b/i.test(msg)) inferredLevel = "warn";
    }
    const level = normalizeLevel(kv.level ?? inferredLevel, status);

    return {
      lineNo,
      raw: line,
      format: "syslog",
      ts,
      timestamp: ts != null ? new Date(ts).toISOString() : null,
      level,
      message: msg.trim(),
      service: app,
      host,
      method: kv.method ? kv.method.toUpperCase() : null,
      path: kv.path ? stripQuery(kv.path) : null,
      status,
      latency_ms,
      bytes: toNumber(kv.bytes),
      ip: kv.ip ?? null,
      traceId,
      userAgent: null,
      fields: { rfc: 3164, pid: pid ? Number(pid) : null, pri, ...kv },
    };
  }

  return null;
}

// Generic timestamped app logs:
// 2026-12-25T10:12:01.123Z [ERROR] [svc=payments] [req=abc] Payment failed ...
// 2026-12-25 10:12:01,123 WARN  worker-1 - Retrying job ...
const GENERIC_RE = /^(\d{4}[-/]\d{2}[-/]\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?:\[([A-Za-z]+)\]|([A-Z]{3,8}):?)\s*(.*)$/;

export function parseGenericLine(line, lineNo) {
  const m = line.match(GENERIC_RE);
  if (!m) return null;
  const [, rawTs, bracketLvl, plainLvl, rest] = m;
  const ts = parseTimestamp(rawTs);
  if (ts == null) return null;

  const kv = extractInlineKV(rest);
  const status = toNumber(kv.status ?? kv.status_code ?? kv.code);
  const latency_ms = parseLatencyMs(kv.latency_ms ?? kv.duration_ms ?? kv.latency ?? kv.duration ?? kv.ms);
  const traceId = kv.trace_id ?? kv.traceid ?? kv.req_id ?? kv.request_id ?? kv.req ?? kv.trace ?? null;
  const service = kv.service ?? kv.svc ?? kv.app ?? kv.component ?? null;
  const level = normalizeLevel(bracketLvl ?? plainLvl, status);

  // Strip leading bracketed metadata tags for cleaner message clustering
  const cleanedMsg = rest.replace(/^(?:\[[^\]]+\]\s*)+/, "").trim() || rest.trim();

  return {
    lineNo,
    raw: line,
    format: "generic",
    ts,
    timestamp: new Date(ts).toISOString(),
    level,
    message: cleanedMsg,
    service,
    host: kv.host ?? null,
    method: kv.method ? kv.method.toUpperCase() : null,
    path: kv.path ? stripQuery(kv.path) : null,
    status,
    latency_ms,
    bytes: toNumber(kv.bytes),
    ip: kv.ip ?? null,
    traceId,
    userAgent: null,
    fields: kv,
  };
}

export function parseLine(line, lineNo = 0, formatHint = "auto") {
  if (!line || !line.trim()) return null;
  if (formatHint === "ndjson") return parseNdjsonLine(line, lineNo);
  if (formatHint === "nginx") return parseNginxLine(line, lineNo);
  if (formatHint === "syslog") return parseSyslogLine(line, lineNo);
  if (formatHint === "generic") return parseGenericLine(line, lineNo);

  // Auto-detect order: fastest/most unambiguous first
  const trimmed = line.trimStart();
  if (trimmed.startsWith("{")) {
    const res = parseNdjsonLine(line, lineNo);
    if (res) return res;
  }
  const nginx = parseNginxLine(line, lineNo);
  if (nginx) return nginx;

  const generic = parseGenericLine(line, lineNo);
  if (generic) return generic;

  const syslog = parseSyslogLine(line, lineNo);
  if (syslog) return syslog;

  // Fallback raw event so unstructured lines are still searchable/clusterable
  const kv = extractInlineKV(line);
  const status = toNumber(kv.status);
  return {
    lineNo,
    raw: line,
    format: "generic",
    ts: null,
    timestamp: null,
    level: normalizeLevel(kv.level, status),
    message: line.trim(),
    service: kv.service ?? null,
    host: kv.host ?? null,
    method: kv.method ? kv.method.toUpperCase() : null,
    path: kv.path ? stripQuery(kv.path) : null,
    status,
    latency_ms: parseLatencyMs(kv.latency_ms ?? kv.duration_ms),
    bytes: toNumber(kv.bytes),
    ip: kv.ip ?? null,
    traceId: kv.trace_id ?? kv.traceid ?? kv.req_id ?? kv.request_id ?? kv.req ?? null,
    userAgent: null,
    fields: kv,
  };
}

export function isGzipFile(filePath) {
  if (filePath.endsWith(".gz")) return true;
  try {
    const fd = fs.openSync(filePath, "r");
    const buf = Buffer.alloc(2);
    const bytesRead = fs.readSync(fd, buf, 0, 2, 0);
    fs.closeSync(fd);
    return bytesRead === 2 && buf[0] === 0x1f && buf[1] === 0x8b;
  } catch {
    return false;
  }
}

export async function* streamLogFile(filePath, options = {}) {
  const formatHint = options.format ?? "auto";
  const limit = options.limit ?? Infinity;
  const gzipped = isGzipFile(filePath);

  const rawStream = fs.createReadStream(filePath);
  const input = gzipped ? rawStream.pipe(zlib.createGunzip()) : rawStream;
  const rl = readline.createInterface({ input, crlfDelay: Infinity });

  let lineNo = 0;
  let emitted = 0;
  try {
    for await (const line of rl) {
      lineNo += 1;
      if (!line.trim()) continue;
      const ev = parseLine(line, lineNo, formatHint);
      if (ev) {
        yield ev;
        emitted += 1;
        if (emitted >= limit) break;
      }
    }
  } finally {
    rl.close();
    rawStream.destroy();
  }
}

export async function readLogFile(filePath, options = {}) {
  const stat = fs.statSync(filePath);
  const gzipped = isGzipFile(filePath);
  const events = [];
  const formatCounts = {};
  let totalLines = 0;

  for await (const ev of streamLogFile(filePath, options)) {
    totalLines += 1;
    events.push(ev);
    formatCounts[ev.format] = (formatCounts[ev.format] || 0) + 1;
  }

  return {
    events,
    meta: {
      filePath,
      fileSizeBytes: stat.size,
      gzipped,
      totalLines,
      parsedLines: events.length,
      formatCounts,
    },
  };
}
