# log-forensics-cli

[![CI](https://github.com/AI-GrandFather/log-forensics-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/AI-GrandFather/log-forensics-cli/actions/workflows/ci.yml)
[![Node](https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen)](https://nodejs.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-blue)](./package.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](./LICENSE)

**Zero-dependency streaming log forensics engine for incident response.**

Point it at raw or `.gz` production logs (NDJSON, Nginx/Apache Combined, Syslog RFC 3164/5424, or timestamped app logs) and get:

- **Drain-style Online Log Template Clustering** — collapses thousands of noisy error lines with dynamic UUIDs, IPs, hashes, and numbers into canonical templates (`<*>`).
- **Rolling Z-Score & EWMA Anomaly Detection** — bucketizes traffic into configurable windows (`1m`, `5m`, `15m`, `1h`) and pinpoints exact incident start, peak, and end windows across error rate, p95 latency, and RPS.
- **Distributed Trace Reconstruction** — reassembles interleaved multi-service log lines by `traceId` / `requestId`, computes span deltas, and highlights the exact failing step.
- **Pipe-Query Analytics Engine** — SQL-like filtering, regex matching, `group by`, and `count`, `avg`, `max`, `p50`, `p95`, `p99`, `error_rate` aggregations right from the terminal.
- **Self-Contained Interactive HTML Postmortem Report** — zero-CDN single-file report with inline SVG Error-Rate & P95 Latency timeline (with red anomaly window shading), clickable Drain templates, endpoint latency table, trace timelines, and live log explorer.

No Elasticsearch. No Docker stack. No `node_modules`. Just Node.js 20+.

---

![Terminal demo of log-forensics-cli](docs/demo.svg)

Run it without cloning or installing (Node.js 20 or newer):

```bash
npx github:AI-GrandFather/log-forensics-cli analyze app.ndjson
```

[What changed in the latest version](CHANGELOG.md)

## Quick Start

```bash
git clone https://github.com/AI-GrandFather/log-forensics-cli.git
cd log-forensics-cli
npm test
```

Run directly with Node or link globally:

```bash
npm link
log-forensics --help
```

---

## CLI Commands

### 1. Full Forensic Analysis + HTML Postmortem Report

```bash
log-forensics analyze prod.ndjson.gz --bucket 1m --zscore 2.5 --html postmortem.html
```

Supports `--json` for CI pipelines or downstream tooling, and `--format auto|ndjson|nginx|syslog|generic`.

### 2. Drain Error Template Clustering

```bash
log-forensics cluster prod.ndjson --level error --top 20 --sim 0.45
```

Masks UUIDs, IPs, timestamps, hex hashes, quoted IDs, and numbers before walking a fixed-depth prefix tree so 500+ raw error lines collapse into the handful of root-cause templates that actually matter.

### 3. Anomaly & Spike Window Detection

```bash
log-forensics anomalies nginx-access.log --bucket 1m --zscore 2.5 --window 8
```

Uses a spike-resistant rolling baseline (so a sustained outage does not poison its own Z-score) paired with EWMA variance tracking to flag `error_rate`, `p95_latency`, and `rps_spike` windows.

### 4. Distributed Trace Reconstruction

```bash
# List top failing / slowest traces
log-forensics trace prod.ndjson --list --errors-only

# Reconstruct a single trace with per-step deltas and failing span callout
log-forensics trace prod.ndjson --id trace-deadlock-99
```

### 5. Pipe-Query Filtering & Aggregations

```bash
log-forensics query prod.ndjson \
  "status>=500 AND path~=/api/pay | group by path | agg count, avg(latency_ms), p95(latency_ms), p99(latency_ms), error_rate"
```

Supported filter operators: `==`, `!=`, `>`, `>=`, `<`, `<=`, `~=` (regex), `!~=`, `contains`, boolean `AND`, `OR`, `NOT`, and parentheses.  
Supported aggregations: `count`, `sum(f)`, `avg(f)`, `min(f)`, `max(f)`, `p50(f)`, `p95(f)`, `p99(f)`, `error_rate`, plus `| sort <field> asc|desc` and `| limit <N>`.

---

## Supported Log Formats

| Format | Auto-Detected Features |
| --- | --- |
| **NDJSON / JSONL** | Normalizes `timestamp`/`time`/`ts`/`@timestamp`, `level`/`severity` (including numeric pino/bunyan levels), `msg`/`message`, `status`/`statusCode`, `latency_ms`/`duration`/`responseTime`, `path`/`url`, `traceId`/`requestId`/`req_id`. |
| **Nginx / Apache Combined** | Parses IP, timestamp, HTTP method, path (query stripped), status, bytes, referer, user-agent, optional `rt=` / `request_time=` / trailing float, and inline `trace_id=`. |
| **Syslog (RFC 5424 & 3164)** | Decodes `<PRI>` facility/severity, host, app/service, PID, structured data, and inline `k=v` fields. |
| **Generic App Logs** | Parses ISO-8601 / space-separated / comma-ms timestamps, bracketed or plain levels, service tags, and inline `[req=...]` / `status=...` / `latency_ms=...` metadata. |
| **Gzip (`.gz`)** | Transparently streams `.gz` files via `node:zlib.createGunzip()` (detected by extension or gzip magic bytes `0x1f 0x8b`). |

---

## Architecture

```text
bin/log-forensics.mjs   CLI entrypoint (analyze, cluster, anomalies, trace, query)
src/parsers.mjs         Streaming auto-detecting parsers + transparent .gz support
src/drain.mjs           Fixed-depth prefix tree Drain online log template miner
src/anomaly.mjs         Time-series bucketizer + rolling Z-score & EWMA spike detector
src/trace.mjs           Chronological distributed trace reconstructor & failure locator
src/query.mjs           Recursive-descent filter parser + pipe aggregation engine
src/analyzer.mjs        End-to-end forensic orchestrator
src/report-html.mjs     Zero-CDN interactive HTML postmortem generator + inline SVG charts
test/run.mjs            End-to-end synthetic incident generator & verification suite
```

---

## License

MIT © 2026 [Mian Muhammad Athar](https://atharbuilds.com)
