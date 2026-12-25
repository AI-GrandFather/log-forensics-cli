// Lightweight Pipe-Query Engine: filter | group by <fields> | agg <exprs> | sort <field> | limit <n>
import { computePercentile } from "./anomaly.mjs";

function tokenizeFilter(input) {
  const tokens = [];
  let i = 0;
  const len = input.length;

  while (i < len) {
    const ch = input[i];
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === "(" || ch === ")") {
      tokens.push({ type: ch, value: ch });
      i += 1;
      continue;
    }
    // Two-char / three-char operators
    const three = input.slice(i, i + 3);
    if (three === "!~=") {
      tokens.push({ type: "OP", value: "!~=" });
      i += 3;
      continue;
    }
    const two = input.slice(i, i + 2);
    if (["==", "!=", ">=", "<=", "~="].includes(two)) {
      tokens.push({ type: "OP", value: two });
      i += 2;
      continue;
    }
    if (["=", ">", "<"].includes(ch)) {
      tokens.push({ type: "OP", value: ch === "=" ? "==" : ch });
      i += 1;
      continue;
    }
    // Quoted string
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let val = "";
      i += 1;
      while (i < len && input[i] !== quote) {
        if (input[i] === "\\" && i + 1 < len) {
          val += input[i + 1];
          i += 2;
        } else {
          val += input[i];
          i += 1;
        }
      }
      if (i >= len) throw new Error("Unterminated string literal in query filter");
      i += 1;
      tokens.push({ type: "STRING", value: val });
      continue;
    }
    // Regex literal /pattern/flags when preceded by ~= or !~= (only if closing / is followed by flags + delimiter)
    if (ch === "/" && tokens.length > 0 && (tokens[tokens.length - 1].value === "~=" || tokens[tokens.length - 1].value === "!~=")) {
      let j = i + 1;
      let pat = "";
      while (j < len && input[j] !== "/") {
        if (input[j] === "\\" && j + 1 < len) {
          pat += "\\" + input[j + 1];
          j += 2;
        } else {
          pat += input[j];
          j += 1;
        }
      }
      if (j < len && input[j] === "/") {
        let k = j + 1;
        let flags = "";
        while (k < len && /[gimsuy]/.test(input[k])) {
          flags += input[k];
          k += 1;
        }
        if (k >= len || /[\s)]/.test(input[k])) {
          tokens.push({ type: "REGEX", value: pat, flags });
          i = k;
          continue;
        }
      }
      // Otherwise fall through to unquoted WORD (e.g. path~=/api/pay)
    }

    // Word / number / unquoted path
    let word = "";
    while (i < len && !/[\s()=<>!~]/.test(input[i])) {
      word += input[i];
      i += 1;
    }
    if (!word) {
      throw new Error(`Unexpected character "${ch}" at position ${i} in filter`);
    }
    const upper = word.toUpperCase();
    if (upper === "AND" || upper === "OR" || upper === "NOT") {
      tokens.push({ type: upper, value: upper });
    } else if (upper === "CONTAINS") {
      tokens.push({ type: "OP", value: "contains" });
    } else if (/^-?\d+(?:\.\d+)?$/.test(word)) {
      tokens.push({ type: "NUMBER", value: Number(word) });
    } else if (word === "true" || word === "false") {
      tokens.push({ type: "BOOL", value: word === "true" });
    } else if (word === "null") {
      tokens.push({ type: "NULL", value: null });
    } else {
      tokens.push({ type: "WORD", value: word });
    }
  }
  return tokens;
}

export function parseFilter(expr) {
  const cleaned = expr.trim().replace(/^(?:filter|where)\s+/i, "");
  if (!cleaned || cleaned === "*") return () => true;

  const tokens = tokenizeFilter(cleaned);
  let pos = 0;

  function peek() { return tokens[pos]; }
  function consume() { return tokens[pos++]; }

  function parseOr() {
    let left = parseAnd();
    while (peek()?.type === "OR") {
      consume();
      const right = parseAnd();
      const l = left;
      left = (ev) => l(ev) || right(ev);
    }
    return left;
  }

  function parseAnd() {
    let left = parseNot();
    while (peek()?.type === "AND") {
      consume();
      const right = parseNot();
      const l = left;
      left = (ev) => l(ev) && right(ev);
    }
    return left;
  }

  function parseNot() {
    if (peek()?.type === "NOT") {
      consume();
      const inner = parseNot();
      return (ev) => !inner(ev);
    }
    return parsePrimary();
  }

  function parsePrimary() {
    const tok = peek();
    if (!tok) throw new Error("Unexpected end of filter expression");
    if (tok.type === "(") {
      consume();
      const inner = parseOr();
      if (peek()?.type !== ")") throw new Error('Missing closing ")" in filter expression');
      consume();
      return inner;
    }
    const fieldTok = consume();
    if (fieldTok.type !== "WORD" && fieldTok.type !== "STRING") {
      throw new Error(`Expected field name in filter, got "${fieldTok.value}"`);
    }
    const opTok = consume();
    if (!opTok || opTok.type !== "OP") {
      throw new Error(`Expected comparison operator after "${fieldTok.value}"`);
    }
    const valTok = consume();
    if (!valTok) {
      throw new Error(`Expected value after operator "${opTok.value}"`);
    }
    return buildComparison(fieldTok.value, opTok.value, valTok);
  }

  const fn = parseOr();
  if (pos < tokens.length) {
    throw new Error(`Unexpected token "${tokens[pos].value}" in filter expression`);
  }
  return fn;
}

export function getFieldValue(ev, fieldPath) {
  if (fieldPath in ev) return ev[fieldPath];
  if (ev.fields && fieldPath in ev.fields) return ev.fields[fieldPath];
  const parts = fieldPath.split(".");
  let cur = ev;
  for (const p of parts) {
    if (cur == null || typeof cur !== "object") return undefined;
    cur = cur[p];
  }
  return cur;
}

function buildComparison(field, op, valTok) {
  if (op === "~=" || op === "!~=") {
    const re = valTok.type === "REGEX"
      ? new RegExp(valTok.value, valTok.flags || "i")
      : new RegExp(String(valTok.value), "i");
    const negate = op === "!~=";
    return (ev) => {
      const v = getFieldValue(ev, field);
      const matched = v != null && re.test(String(v));
      return negate ? !matched : matched;
    };
  }
  if (op === "contains") {
    const needle = String(valTok.value).toLowerCase();
    return (ev) => {
      const v = getFieldValue(ev, field);
      return v != null && String(v).toLowerCase().includes(needle);
    };
  }

  const target = valTok.value;
  return (ev) => {
    const v = getFieldValue(ev, field);
    if (op === "==") {
      if (v == null || target == null) return v === target;
      if (typeof v === "number" && typeof target === "number") return v === target;
      return String(v).toLowerCase() === String(target).toLowerCase();
    }
    if (op === "!=") {
      if (v == null || target == null) return v !== target;
      if (typeof v === "number" && typeof target === "number") return v !== target;
      return String(v).toLowerCase() !== String(target).toLowerCase();
    }
    const nv = typeof v === "number" ? v : Number(v);
    const nt = typeof target === "number" ? target : Number(target);
    if (!Number.isFinite(nv) || !Number.isFinite(nt)) return false;
    if (op === ">") return nv > nt;
    if (op === ">=") return nv >= nt;
    if (op === "<") return nv < nt;
    if (op === "<=") return nv <= nt;
    return false;
  };
}

function splitPipes(queryStr) {
  const stages = [];
  let cur = "";
  let quote = null;
  for (let i = 0; i < queryStr.length; i++) {
    const ch = queryStr[i];
    if (quote) {
      cur += ch;
      if (ch === "\\" && i + 1 < queryStr.length) {
        cur += queryStr[++i];
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === "|") {
      stages.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) stages.push(cur.trim());
  return stages;
}

function parseAggSpecs(specStr) {
  const body = specStr.replace(/^agg(?:regate)?\s+/i, "").trim();
  const parts = body.split(",").map((s) => s.trim()).filter(Boolean);
  return parts.map((part) => {
    const aliasMatch = part.match(/^(.+?)\s+as\s+([a-zA-Z_][a-zA-Z0-9_]*)$/i);
    const expr = aliasMatch ? aliasMatch[1].trim() : part;
    const alias = aliasMatch ? aliasMatch[2].trim() : null;

    if (/^count(?:\(\s*\*?\s*\))?$/i.test(expr)) {
      return { fn: "count", field: null, name: alias ?? "count" };
    }
    if (/^error_rate(?:\(\s*\))?$/i.test(expr)) {
      return { fn: "error_rate", field: null, name: alias ?? "error_rate" };
    }
    const fnMatch = expr.match(/^(sum|avg|min|max|p50|p95|p99)\(\s*([a-zA-Z0-9_.-]+)\s*\)$/i);
    if (!fnMatch) {
      throw new Error(`Unsupported aggregation expression "${part}"`);
    }
    const fn = fnMatch[1].toLowerCase();
    const field = fnMatch[2];
    return { fn, field, name: alias ?? `${fn}_${field}` };
  });
}

function computeAggValue(groupEvents, spec) {
  if (spec.fn === "count") return groupEvents.length;
  if (spec.fn === "error_rate") {
    if (groupEvents.length === 0) return 0;
    let errs = 0;
    for (const e of groupEvents) {
      if (e.level === "error" || e.level === "fatal" || (e.status != null && e.status >= 500)) errs += 1;
    }
    return Number(((errs / groupEvents.length) * 100).toFixed(2));
  }
  const nums = [];
  for (const e of groupEvents) {
    const v = getFieldValue(e, spec.field);
    if (typeof v === "number" && Number.isFinite(v)) nums.push(v);
  }
  if (nums.length === 0) return null;
  if (spec.fn === "sum") return Number(nums.reduce((a, b) => a + b, 0).toFixed(2));
  if (spec.fn === "avg") return Number((nums.reduce((a, b) => a + b, 0) / nums.length).toFixed(2));
  nums.sort((a, b) => a - b);
  if (spec.fn === "min") return Number(nums[0].toFixed(2));
  if (spec.fn === "max") return Number(nums[nums.length - 1].toFixed(2));
  if (spec.fn === "p50") return Number(computePercentile(nums, 50).toFixed(2));
  if (spec.fn === "p95") return Number(computePercentile(nums, 95).toFixed(2));
  if (spec.fn === "p99") return Number(computePercentile(nums, 99).toFixed(2));
  return null;
}

export function runQuery(events, queryString) {
  const stages = splitPipes(String(queryString || "").trim());
  const filters = [];
  let groupBy = null;
  let aggs = null;
  let sortSpec = null;
  let limit = null;

  for (const stage of stages) {
    if (/^group\s+by\s+/i.test(stage)) {
      groupBy = stage.replace(/^group\s+by\s+/i, "").split(",").map((s) => s.trim()).filter(Boolean);
    } else if (/^agg(?:regate)?\s+/i.test(stage) || /^(?:count|error_rate|sum|avg|min|max|p50|p95|p99)\b/i.test(stage)) {
      aggs = parseAggSpecs(stage);
    } else if (/^sort\s+/i.test(stage)) {
      const m = stage.match(/^sort\s+([a-zA-Z0-9_.-]+)(?:\s+(asc|desc))?$/i);
      if (!m) throw new Error(`Invalid sort stage "${stage}"`);
      sortSpec = { field: m[1], dir: (m[2] || "desc").toLowerCase() };
    } else if (/^limit\s+/i.test(stage)) {
      const m = stage.match(/^limit\s+(\d+)$/i);
      if (!m) throw new Error(`Invalid limit stage "${stage}"`);
      limit = Number(m[1]);
    } else {
      filters.push(parseFilter(stage));
    }
  }

  let matched = events;
  for (const fn of filters) {
    matched = matched.filter(fn);
  }

  // Aggregation / Group By mode
  if (groupBy || aggs) {
    const activeAggs = aggs ?? [{ fn: "count", field: null, name: "count" }];
    const groupFields = groupBy ?? [];
    const groups = new Map();

    for (const ev of matched) {
      const keyVals = groupFields.map((f) => {
        const v = getFieldValue(ev, f);
        return v == null ? "(none)" : String(v);
      });
      const key = groupFields.length > 0 ? keyVals.join("\u0000") : "__all__";
      let entry = groups.get(key);
      if (!entry) {
        entry = { keyVals, events: [] };
        groups.set(key, entry);
      }
      entry.events.push(ev);
    }

    let rows = [];
    for (const entry of groups.values()) {
      const row = {};
      groupFields.forEach((f, idx) => { row[f] = entry.keyVals[idx]; });
      for (const spec of activeAggs) {
        row[spec.name] = computeAggValue(entry.events, spec);
      }
      rows.push(row);
    }

    const sortField = sortSpec?.field ?? activeAggs[0].name;
    const sortDir = sortSpec?.dir ?? "desc";
    rows.sort((a, b) => {
      const av = a[sortField];
      const bv = b[sortField];
      if (av === bv) return 0;
      if (av == null) return 1;
      if (bv == null) return -1;
      const cmp = typeof av === "number" && typeof bv === "number"
        ? av - bv
        : String(av).localeCompare(String(bv));
      return sortDir === "asc" ? cmp : -cmp;
    });

    if (limit != null) rows = rows.slice(0, limit);
    const columns = [...groupFields, ...activeAggs.map((a) => a.name)];
    return {
      kind: "aggregate",
      columns,
      rows,
      matchedCount: matched.length,
      totalCount: events.length,
    };
  }

  // Raw row projection mode
  let rows = matched;
  if (sortSpec) {
    rows = rows.slice().sort((a, b) => {
      const av = getFieldValue(a, sortSpec.field);
      const bv = getFieldValue(b, sortSpec.field);
      if (av === bv) return 0;
      if (av == null) return 1;
      if (bv == null) return -1;
      const cmp = typeof av === "number" && typeof bv === "number"
        ? av - bv
        : String(av).localeCompare(String(bv));
      return sortSpec.dir === "asc" ? cmp : -cmp;
    });
  }
  if (limit != null) rows = rows.slice(0, limit);

  const projected = rows.map((e) => ({
    lineNo: e.lineNo,
    timestamp: e.timestamp ?? "-",
    level: e.level,
    service: e.service ?? "-",
    status: e.status ?? "-",
    latency_ms: e.latency_ms ?? "-",
    path: e.path ?? "-",
    traceId: e.traceId ?? "-",
    message: e.message.length > 90 ? e.message.slice(0, 87) + "..." : e.message,
  }));

  return {
    kind: "rows",
    columns: ["lineNo", "timestamp", "level", "service", "status", "latency_ms", "path", "traceId", "message"],
    rows: projected,
    matchedCount: matched.length,
    totalCount: events.length,
  };
}

export function formatTable(columns, rows) {
  if (rows.length === 0) return "(no matching rows)";
  const widths = columns.map((col) => {
    let w = col.length;
    for (const r of rows) {
      const s = r[col] == null ? "-" : String(r[col]);
      if (s.length > w) w = s.length;
    }
    return Math.min(w, 96);
  });

  const pad = (val, width) => {
    const s = val == null ? "-" : String(val);
    return s.length > width ? s.slice(0, width - 3) + "..." : s.padEnd(width);
  };

  const header = columns.map((c, i) => pad(c, widths[i])).join(" | ");
  const sep = widths.map((w) => "-".repeat(w)).join("-+-");
  const body = rows.map((r) => columns.map((c, i) => pad(r[c], widths[i])).join(" | "));
  return [header, sep, ...body].join("\n");
}
