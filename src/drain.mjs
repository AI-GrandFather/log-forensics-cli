// Drain-style Online Log Template Miner (fixed-depth prefix tree + token similarity)

const MASK_RULES = [
  // UUIDs
  [/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, "<UUID>"],
  // ISO-8601 timestamps
  [/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b/g, "<TS>"],
  // IPv4 with optional port
  [/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b/g, "<IP>"],
  // IPv6 (simplified compressed/full)
  [/\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b/gi, "<IP>"],
  // Emails
  [/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "<EMAIL>"],
  // Hex strings / hashes (0x... or >=8 hex chars containing at least one digit)
  [/\b0x[0-9a-f]+\b/gi, "<HEX>"],
  [/\b(?=[0-9a-f]*\d)[0-9a-f]{8,64}\b/gi, "<HEX>"],
  // Quoted variable strings (single or double quotes with IDs/paths)
  [/"[^"]{1,64}"/g, '"<*>"'],
  [/'[^']{1,64}'/g, "'<*>'"],
  // Key=value pairs: preserve key, mask dynamic value
  [/(\b[a-zA-Z_][a-zA-Z0-9_.-]{1,24}=)([^\s,;\)\]]+)/g, "$1<*>"],
  // Durations & byte sizes
  [/\b\d+(?:\.\d+)?(?:ms|us|ns|s|m|h|kb|mb|gb|b)\b/gi, "<NUM>"],
  // Standalone numbers (int / float / negative)
  [/\b-?\d+(?:\.\d+)?\b/g, "<NUM>"],
];

const WILDCARD = "<*>";

export function preprocessMessage(message) {
  let s = String(message || "").trim();
  for (const [re, replacement] of MASK_RULES) {
    s = s.replace(re, replacement);
  }
  return s;
}

export function tokenize(maskedMessage) {
  return maskedMessage
    .split(/\s+/)
    .filter(Boolean)
    .map((tok) => {
      if (tok === "<UUID>" || tok === "<TS>" || tok === "<IP>" || tok === "<EMAIL>" || tok === "<HEX>" || tok === "<NUM>") {
        return WILDCARD;
      }
      return tok;
    });
}

function hasDigitOrWildcard(token) {
  return token === WILDCARD || token.includes("<") || /\d/.test(token);
}

function seqSimilarity(templateTokens, logTokens) {
  let matches = 0;
  let wildcards = 0;
  const len = templateTokens.length;
  for (let i = 0; i < len; i++) {
    if (templateTokens[i] === WILDCARD) {
      wildcards += 1;
    } else if (templateTokens[i] === logTokens[i]) {
      matches += 1;
    }
  }
  return {
    sim: len === 0 ? 1 : (matches + wildcards * 0.5) / len,
    exactSim: len === 0 ? 1 : matches / len,
    wildcards,
  };
}

function mergeTemplate(templateTokens, logTokens) {
  const merged = new Array(templateTokens.length);
  for (let i = 0; i < templateTokens.length; i++) {
    merged[i] = templateTokens[i] === logTokens[i] ? templateTokens[i] : WILDCARD;
  }
  return merged;
}

class TreeNode {
  constructor(depth = 0) {
    this.depth = depth;
    this.children = new Map();
    this.clusters = [];
  }
}

export class DrainClusterer {
  constructor(options = {}) {
    this.depth = Math.max(2, options.depth ?? 4);
    this.simThreshold = options.simThreshold ?? 0.45;
    this.maxChildren = options.maxChildren ?? 100;
    this.maxClusters = options.maxClusters ?? 2000;
    this.root = new TreeNode(0);
    this.clusters = [];
    this.totalProcessed = 0;
  }

  _traverse(tokens, createMissing = false) {
    const lenKey = String(tokens.length);
    let node = this.root.children.get(lenKey);
    if (!node) {
      if (!createMissing) return null;
      node = new TreeNode(1);
      this.root.children.set(lenKey, node);
    }

    const maxPrefixDepth = Math.min(this.depth - 2, tokens.length);
    for (let i = 0; i < maxPrefixDepth; i++) {
      const tok = tokens[i];
      const key = hasDigitOrWildcard(tok) ? WILDCARD : tok;

      let next = node.children.get(key);
      if (!next) {
        if (!createMissing) {
          next = node.children.get(WILDCARD);
          if (!next) return null;
        } else {
          if (node.children.size >= this.maxChildren) {
            next = node.children.get(WILDCARD);
            if (!next) {
              next = new TreeNode(node.depth + 1);
              node.children.set(WILDCARD, next);
            }
          } else {
            next = new TreeNode(node.depth + 1);
            node.children.set(key, next);
          }
        }
      }
      node = next;
    }

    return node;
  }

  _findBestCluster(leaf, tokens) {
    let best = null;
    let bestScore = -1;
    let bestWildcards = Infinity;

    for (const cluster of leaf.clusters) {
      const { sim, wildcards } = seqSimilarity(cluster.templateTokens, tokens);
      if (sim > bestScore || (sim === bestScore && wildcards < bestWildcards)) {
        bestScore = sim;
        bestWildcards = wildcards;
        best = cluster;
      }
    }
    return bestScore >= this.simThreshold ? best : null;
  }

  add(event) {
    this.totalProcessed += 1;
    const masked = preprocessMessage(event.message ?? event.raw ?? "");
    const tokens = tokenize(masked);
    if (tokens.length === 0) return null;

    const leaf = this._traverse(tokens, true);
    let cluster = this._findBestCluster(leaf, tokens);

    if (cluster) {
      cluster.templateTokens = mergeTemplate(cluster.templateTokens, tokens);
      cluster.template = cluster.templateTokens.join(" ");
      cluster.count += 1;
      if (event.ts != null) {
        if (cluster.firstSeen == null || event.ts < cluster.firstSeen) cluster.firstSeen = event.ts;
        if (cluster.lastSeen == null || event.ts > cluster.lastSeen) cluster.lastSeen = event.ts;
      }
      if (event.level) cluster.levels[event.level] = (cluster.levels[event.level] || 0) + 1;
      if (event.service) cluster.services.add(event.service);
      return cluster;
    }

    if (this.clusters.length >= this.maxClusters) {
      // Attach to closest existing cluster in leaf if available, otherwise skip creating new
      if (leaf.clusters.length > 0) {
        leaf.clusters[0].count += 1;
        return leaf.clusters[0];
      }
      return null;
    }

    cluster = {
      id: `T${this.clusters.length + 1}`,
      templateTokens: tokens.slice(),
      template: tokens.join(" "),
      count: 1,
      firstSeen: event.ts ?? null,
      lastSeen: event.ts ?? null,
      levels: event.level ? { [event.level]: 1 } : {},
      services: new Set(event.service ? [event.service] : []),
      sampleRaw: event.raw ?? event.message ?? "",
      sampleLineNo: event.lineNo ?? 0,
    };

    leaf.clusters.push(cluster);
    this.clusters.push(cluster);
    return cluster;
  }

  getClusters(options = {}) {
    const minCount = options.minCount ?? 1;
    const top = options.top ?? 50;
    const levelFilter = options.level ? options.level.toLowerCase() : null;

    const total = this.totalProcessed || 1;
    return this.clusters
      .filter((c) => {
        if (c.count < minCount) return false;
        if (levelFilter && !(c.levels[levelFilter] > 0)) return false;
        return true;
      })
      .sort((a, b) => b.count - a.count)
      .slice(0, top)
      .map((c) => ({
        id: c.id,
        template: c.template,
        count: c.count,
        sharePct: Number(((c.count / total) * 100).toFixed(2)),
        firstSeen: c.firstSeen != null ? new Date(c.firstSeen).toISOString() : null,
        lastSeen: c.lastSeen != null ? new Date(c.lastSeen).toISOString() : null,
        levels: c.levels,
        services: [...c.services],
        sampleRaw: c.sampleRaw,
        sampleLineNo: c.sampleLineNo,
      }));
  }

  getStats() {
    return {
      totalProcessed: this.totalProcessed,
      clusterCount: this.clusters.length,
      compressionRatio: this.clusters.length > 0
        ? Number((this.totalProcessed / this.clusters.length).toFixed(2))
        : 0,
    };
  }
}
