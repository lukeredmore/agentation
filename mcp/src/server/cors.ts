import type { IncomingMessage, ServerResponse } from "node:http";

/**
 * Origins a developer's own dev server can plausibly run on. Anything else,
 * including the `null` origin of file:// pages, needs AGENTATION_CORS_ORIGINS.
 */
export function isLocalDevOrigin(origin: string): boolean {
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return false;
  }
  if (!["http:", "https:"].includes(url.protocol)) return false;
  const host = url.hostname.toLowerCase();
  const bare = host.startsWith("[") ? host.slice(1, -1) : host;
  if (bare === "localhost" || bare === "::1" || bare.endsWith(".localhost")) return true;
  if (/^127\.\d+\.\d+\.\d+$/.test(bare)) return true;
  if (/^10\.\d+\.\d+\.\d+$/.test(bare) || /^192\.168\.\d+\.\d+$/.test(bare)) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\.\d+\.\d+$/.test(bare)) return true;
  return /\.(local|test|internal)$/.test(bare);
}

type WildcardOrigin = {
  protocol: string;
  port: string;
  prefix: string;
  suffix: string;
  parentDomain: string;
};

function parseWildcardOrigin(entry: string): WildcardOrigin | null {
  const firstStar = entry.indexOf('*');
  if (firstStar === -1 || firstStar !== entry.lastIndexOf('*')) return null;
  const schemeEnd = entry.indexOf('://');
  if (schemeEnd === -1 || firstStar < schemeEnd + 3) return null;
  const hostStart = schemeEnd + 3;
  const hostEndMatch = entry.slice(hostStart).search(/[/:?#]/);
  const hostEnd = hostEndMatch === -1 ? entry.length : hostStart + hostEndMatch;
  if (firstStar >= hostEnd) return null;
  const rawHost = entry.slice(hostStart, hostEnd);
  if (rawHost.includes('@') || rawHost.includes('[')) return null;
  const url = new URL(entry.slice(0, firstStar) + 'a' + entry.slice(firstStar + 1));
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password ||
      url.pathname !== '/' || url.search || url.hash) return null;
  const labels = rawHost.toLowerCase().split('.');
  if (labels.length < 2 || !labels[0].includes('*')) return null;
  const [prefix, suffix] = labels[0].split('*');
  if (!/^[a-z0-9-]*$/.test(prefix) || !/^[a-z0-9-]*$/.test(suffix)) return null;
  const parentDomain = labels.slice(1).join('.');
  if (!parentDomain || labels.slice(1).some(l => !l)) return null;
  return { protocol: url.protocol, port: url.port, prefix, suffix, parentDomain };
}

function matchWildcardOrigin(rule: WildcardOrigin, origin: string): boolean {
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return false;
  }
  if (url.origin !== origin) return false;
  if (url.protocol !== rule.protocol || url.port !== rule.port) return false;
  const host = url.hostname.toLowerCase();
  const dot = host.indexOf('.');
  if (dot === -1 || host.slice(dot + 1) !== rule.parentDomain) return false;
  const label = host.slice(0, dot);
  return label.length > rule.prefix.length + rule.suffix.length &&
    label.startsWith(rule.prefix) &&
    label.endsWith(rule.suffix);
}

export function createCorsPolicy(value = process.env.AGENTATION_CORS_ORIGINS) {
  const entries = value === undefined ? [] : value.split(',').map(s => s.trim()).filter(Boolean);
  const wildcard = entries.length === 1 && entries[0] === '*';
  const localDefault = value === undefined;
  const origins = new Set<string>();
  const wildcardOrigins: WildcardOrigin[] = [];
  if (!wildcard) {
    for (const entry of entries) {
      try {
        if (entry.includes('*')) {
          const parsed = parseWildcardOrigin(entry);
          if (!parsed) throw new Error();
          wildcardOrigins.push(parsed);
        } else {
          const url = new URL(entry);
          if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password ||
              url.pathname !== '/' || url.search || url.hash) throw new Error();
          origins.add(url.origin);
        }
      } catch {
        throw new Error('AGENTATION_CORS_ORIGINS must be a comma-separated list of HTTP(S) origins (optional single * in the leftmost subdomain label), or * by itself. Regex patterns are not supported.');
      }
    }
  }
  const allowed = (origin: string) =>
    wildcard ||
    origins.has(origin) ||
    wildcardOrigins.some(rule => matchWildcardOrigin(rule, origin)) ||
    (localDefault && isLocalDevOrigin(origin));

  // Run once at the request boundary, before routing, mutations or cloud proxying.
  return (req: IncomingMessage, res: ServerResponse): boolean => {
    const origin = req.headers.origin;
    if (!wildcard) res.setHeader('Vary', 'Origin');
    if (!wildcard && origin !== undefined && !allowed(origin)) return false;
    if (wildcard || origin) res.setHeader('Access-Control-Allow-Origin', wildcard ? '*' : origin!);
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID');
    res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id');
    return true;
  };
}
