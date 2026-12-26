import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { Readable } from "node:stream";
import zlib from "node:zlib";
import { z } from "zod";
import { capOutput } from "./bash.js";
import type { HarnessTool } from "./registry.js";
import { recordGateDecision } from "./safety/pre-tool-gate.js";

export const READ_URL_DEFAULT_TIMEOUT_MS = 15_000;
export const READ_URL_DEFAULT_MAX_CHARS = 16_000;
export const READ_URL_MAX_BYTES = 2 * 1024 * 1024;
export const READ_URL_MAX_REDIRECTS = 5;
const HTML_PARSE_MAX_CHARS = 512 * 1024;

const ReadUrlInputSchema = z.object({
  url: z.string().trim().min(1).max(2_048),
  max_chars: z.number().int().min(500).max(32_000).optional(),
  timeout_ms: z.number().int().min(1_000).max(30_000).optional(),
});

type ReadUrlInput = z.infer<typeof ReadUrlInputSchema>;

export interface ReadUrlDeps {
  fetchImpl?: typeof fetch;
  lookupImpl?: (hostname: string) => Promise<Array<{ address: string }>>;
}

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata.google.internal",
  "metadata",
]);

function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split(".").map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts as [number, number, number, number];
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && parts[2] === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && parts[2] === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 88 && parts[2] === 99) return true; // 192.88.99.0/24 (6to4 relay)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && parts[2] === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && parts[2] === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // multicast + reserved
  return false;
}

/**
 * Parses a valid IPv6 address (with optional `::` compression and/or embedded
 * trailing IPv4 dotted-quad) into 8 numeric 16-bit hextets so range checks are
 * immune to expanded/non-canonical representations like `0:0:0:0:0:0:0:1` or
 * `0064:ff9b::127.0.0.1`.
 */
function parseIpv6Hextets(raw: string): number[] | null {
  const clean = raw.split("%")[0] ?? raw;
  const doubleColonParts = clean.split("::");
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]!;
      if (tok.includes(".")) {
        // Embedded IPv4 must be the final token.
        if (i !== tokens.length - 1) return null;
        const v4 = tok.split(".").map((p) => Number(p));
        if (v4.length !== 4 || v4.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
          return null;
        }
        out.push(((v4[0]! << 8) | v4[1]!) & 0xffff);
        out.push(((v4[2]! << 8) | v4[3]!) & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  if (doubleColonParts.length === 1) {
    const parts = parseSide(doubleColonParts[0]!);
    return parts && parts.length === 8 ? parts : null;
  }

  const left = parseSide(doubleColonParts[0]!);
  const right = parseSide(doubleColonParts[1]!);
  if (!left || !right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function hextetsToIpv4(hi: number, lo: number): string {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

/**
 * Returns true if `ip` is a loopback, private, link-local, multicast, or
 * reserved address that must not be fetched by `read_url` (SSRF defense).
 */
export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, "");
  const version = net.isIP(ip);
  if (version === 4) return isPrivateIpv4(ip);
  if (version === 6) {
    const h = parseIpv6Hextets(ip);
    if (!h) return true;
    const [h0, h1, h2, h3, h4, h5, h6, h7] = h as [
      number,
      number,
      number,
      number,
      number,
      number,
      number,
      number,
    ];
    // ::/128 (unspecified) and ::1/128 (loopback) and deprecated ::/96 (IPv4-compat)
    if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) {
      return true;
    }
    // ::ffff:0:0/96 (IPv4-mapped)
    if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0xffff) {
      return isPrivateIpv4(hextetsToIpv4(h6, h7));
    }
    // ::ffff:0:0:0/96 (IPv4-translated RFC 2765)
    if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0xffff && h5 === 0) {
      return isPrivateIpv4(hextetsToIpv4(h6, h7));
    }
    // 64:ff9b::/96 and 64:ff9b:1::/48 (NAT64)
    if (h0 === 0x0064 && h1 === 0xff9b) {
      if ((h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) || h2 === 0x0001) {
        return true;
      }
    }
    // 100::/64 (discard-only prefix)
    if (h0 === 0x0100 && h1 === 0 && h2 === 0 && h3 === 0) return true;
    // 2001::/32 (Teredo; embedded IPv4 in h6..h7 is IPv4 tunneling)
    if (h0 === 0x2001 && h1 === 0x0000) return true;
    // 2001:db8::/32 (documentation)
    if (h0 === 0x2001 && h1 === 0x0db8) return true;
    // 2002::/16 (6to4 embedding an IPv4 address in h1..h2)
    if (h0 === 0x2002) return isPrivateIpv4(hextetsToIpv4(h1, h2));
    // fc00::/7 (ULA)
    if ((h0 & 0xfe00) === 0xfc00) return true;
    // fe80::/10 (link-local)
    if ((h0 & 0xffc0) === 0xfe80) return true;
    // fec0::/10 (deprecated site-local)
    if ((h0 & 0xffc0) === 0xfec0) return true;
    // ff00::/8 (multicast)
    if ((h0 & 0xff00) === 0xff00) return true;
    return false;
  }
  return true;
}

interface VerifiedTarget {
  url: URL;
  pinnedAddress: string;
  pinnedFamily: 4 | 6;
}

function raceWithSignal<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return promise;
  if (signal.aborted) {
    void promise.catch(() => undefined);
    return Promise.reject(new Error("aborted"));
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      void promise.catch(() => undefined);
      reject(new Error("aborted"));
    };
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (val) => {
        signal.removeEventListener("abort", onAbort);
        resolve(val);
      },
      (err) => {
        signal.removeEventListener("abort", onAbort);
        reject(err);
      },
    );
  });
}

async function assertSafeUrl(
  rawUrl: string,
  lookupImpl: (hostname: string) => Promise<Array<{ address: string }>>,
  signal?: AbortSignal,
): Promise<VerifiedTarget> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`invalid URL: ${rawUrl}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`unsupported URL protocol: ${parsed.protocol}`);
  }
  // Strip brackets and trailing DNS root dots (e.g. `localhost.` -> `localhost`).
  const host = parsed.hostname
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "")
    .toLowerCase();
  if (!host) {
    throw new Error("URL hostname is empty");
  }
  if (
    BLOCKED_HOSTNAMES.has(host) ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    throw new Error(`SSRF blocked: private/local hostname "${host}" is not allowed`);
  }
  const ipVersion = net.isIP(host);
  if (ipVersion !== 0) {
    if (isPrivateOrReservedIp(host)) {
      throw new Error(`SSRF blocked: private/reserved IP "${host}" is not allowed`);
    }
    return { url: parsed, pinnedAddress: host, pinnedFamily: ipVersion as 4 | 6 };
  }

  let addresses: Array<{ address: string }>;
  try {
    addresses = await raceWithSignal(lookupImpl(host), signal);
  } catch (err) {
    throw new Error(
      `DNS lookup failed for "${host}": ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!addresses || addresses.length === 0) {
    throw new Error(`DNS lookup returned no addresses for "${host}"`);
  }
  for (const entry of addresses) {
    if (isPrivateOrReservedIp(entry.address)) {
      throw new Error(
        `SSRF blocked: "${host}" resolved to private/reserved IP "${entry.address}"`,
      );
    }
  }
  const firstAddr = addresses[0]!.address;
  const family = net.isIP(firstAddr);
  if (family !== 4 && family !== 6) {
    throw new Error(`DNS lookup returned invalid IP "${firstAddr}" for "${host}"`);
  }
  return { url: parsed, pinnedAddress: firstAddr, pinnedFamily: family };
}

/**
 * Performs an HTTP(S) GET pinned to the already-validated IP address so a
 * TTL=0 DNS rebinding attack cannot swap the destination between lookup and connect.
 */
function pinnedHttpGet(
  target: VerifiedTarget,
  headers: Record<string, string>,
  signal: AbortSignal,
): Promise<Response> {
  return new Promise((resolve, reject) => {
    const isHttps = target.url.protocol === "https:";
    const mod = isHttps ? https : http;
    const req = mod.request(
      {
        protocol: target.url.protocol,
        hostname: target.url.hostname.replace(/^\[|\]$/g, ""),
        port: target.url.port || (isHttps ? 443 : 80),
        path: `${target.url.pathname}${target.url.search}`,
        method: "GET",
        headers: {
          ...headers,
          "Accept-Encoding": "gzip, deflate, br",
        },
        signal,
        ...(isHttps
          ? { servername: target.url.hostname.replace(/^\[|\]$/g, "") }
          : {}),
        lookup: (_hostname, opts, cb) => {
          if (opts && typeof opts === "object" && (opts as { all?: boolean }).all) {
            (
              cb as unknown as (
                err: null,
                addresses: Array<{ address: string; family: number }>,
              ) => void
            )(null, [{ address: target.pinnedAddress, family: target.pinnedFamily }]);
            return;
          }
          cb(null, target.pinnedAddress, target.pinnedFamily);
        },
      },
      (res) => {
        const resHeaders = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          if (v === undefined) continue;
          if (Array.isArray(v)) {
            for (const item of v) resHeaders.append(k, item);
          } else {
            resHeaders.set(k, v);
          }
        }
        const status = res.statusCode ?? 0;
        const noBodyStatus = status === 204 || status === 304 || (status >= 300 && status < 400);
        if (noBodyStatus) {
          // Never construct or pipe into a zlib decompressor for no-body or
          // redirect responses: malformed compressed bodies would emit an
          // unhandled `error` event and crash the Node process.
          res.on("error", () => undefined);
          res.resume();
          resolve(
            new Response(null, {
              status,
              statusText: res.statusMessage ?? "",
              headers: resHeaders,
            }),
          );
          return;
        }

        const encoding = (res.headers["content-encoding"] ?? "").toLowerCase().trim();
        let bodyStream: Readable = res;
        if (encoding === "gzip" || encoding === "deflate" || encoding === "br") {
          const decompressor =
            encoding === "gzip"
              ? zlib.createGunzip()
              : encoding === "deflate"
                ? zlib.createInflate()
                : zlib.createBrotliDecompress();
          res.on("error", (err) => decompressor.destroy(err));
          res.pipe(decompressor);
          bodyStream = decompressor;
        }
        // Destroy the underlying request if the consumer cancels early (e.g. maxBytes).
        bodyStream.on("close", () => {
          if (!res.complete) {
            req.destroy();
          }
        });
        const webStream = Readable.toWeb(bodyStream) as unknown as ReadableStream<Uint8Array>;
        resolve(
          new Response(webStream, {
            status,
            statusText: res.statusMessage ?? "",
            headers: resHeaders,
          }),
        );
      },
    );
    req.on("error", reject);
    req.end();
  });
}

function decodeHtmlEntities(text: string): string {
  return text
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#(\d+);/g, (_m, dec) => {
      const cp = Number(dec);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff
        ? String.fromCodePoint(cp)
        : "";
    })
    .replace(/&#x([0-9a-f]+);/gi, (_m, hex) => {
      const cp = parseInt(hex, 16);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff
        ? String.fromCodePoint(cp)
        : "";
    });
}

/** Linear-time removal of `<!-- ... -->` comments to avoid regex backtracking. */
function stripHtmlComments(input: string): string {
  let out = "";
  let idx = 0;
  while (idx < input.length) {
    const start = input.indexOf("<!--", idx);
    if (start === -1) {
      out += input.slice(idx);
      break;
    }
    out += input.slice(idx, start) + " ";
    const end = input.indexOf("-->", start + 4);
    if (end === -1) break;
    idx = end + 3;
  }
  return out;
}

/** Linear-time removal of `<tag ...>...</tag>` blocks (script/style/svg/etc.). */
function stripBlockTags(input: string, tags: readonly string[]): string {
  let current = input;
  for (const tag of tags) {
    const lower = current.toLowerCase();
    const openNeedle = `<${tag}`;
    const closeNeedle = `</${tag}`;
    let out = "";
    let idx = 0;
    while (idx < current.length) {
      const start = lower.indexOf(openNeedle, idx);
      if (start === -1) {
        out += current.slice(idx);
        break;
      }
      const nextCh = lower[start + openNeedle.length];
      if (nextCh && /[a-z0-9_-]/.test(nextCh)) {
        out += current.slice(idx, start + openNeedle.length);
        idx = start + openNeedle.length;
        continue;
      }
      out += current.slice(idx, start) + " ";
      const closeStart = lower.indexOf(closeNeedle, start + openNeedle.length);
      if (closeStart === -1) break;
      const closeEnd = lower.indexOf(">", closeStart + closeNeedle.length);
      if (closeEnd === -1) break;
      idx = closeEnd + 1;
    }
    current = out;
  }
  return current;
}

/** Converts HTML into readable plain text while stripping scripts/styles/tags. */
export function htmlToReadableText(rawHtml: string): { title: string; text: string } {
  const html =
    rawHtml.length > HTML_PARSE_MAX_CHARS
      ? rawHtml.slice(0, HTML_PARSE_MAX_CHARS)
      : rawHtml;
  const titleMatch = /<title[^>]*>([^<]{0,512})<\/title>/i.exec(html);
  const title = titleMatch
    ? decodeHtmlEntities(titleMatch[1]!.replace(/\s+/g, " ").trim())
    : "";

  const withoutComments = stripHtmlComments(html);
  const withoutBlocks = stripBlockTags(withoutComments, [
    "script",
    "style",
    "noscript",
    "svg",
    "template",
  ]);
  const stripped = withoutBlocks
    .replace(/<(br|hr)\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|li|tr|h[1-6]|section|article|header|footer|pre|blockquote)>/gi, "\n")
    .replace(/<[^>]{1,2048}>/g, " ");

  const text = decodeHtmlEntities(stripped)
    .replace(/\r\n?/g, "\n")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n[ \t]+/g, "\n")
    .replace(/[ \t]{2,}/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  return { title, text };
}

const BINARY_CONTENT_TYPES = [
  "image/",
  "audio/",
  "video/",
  "font/",
  "application/octet-stream",
  "application/pdf",
  "application/zip",
  "application/gzip",
  "application/wasm",
];

function detectCharset(contentType: string, headBytes: Buffer): string {
  const headerMatch = /charset\s*=\s*["']?([a-zA-Z0-9._-]+)["']?/i.exec(contentType);
  if (headerMatch?.[1]) return headerMatch[1].trim();
  const headAscii = headBytes.subarray(0, 4096).toString("latin1");
  const metaCharset =
    /<meta\s+[^>]*charset\s*=\s*["']?([a-zA-Z0-9._-]+)["']?/i.exec(headAscii);
  if (metaCharset?.[1]) return metaCharset[1].trim();
  return "utf-8";
}

function decodeBytes(bytes: Buffer, contentType: string): string {
  const charset = detectCharset(contentType, bytes);
  try {
    return new TextDecoder(charset, { fatal: false }).decode(bytes);
  } catch {
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  }
}

async function readBoundedBody(
  res: Response,
  maxBytes: number,
  contentType: string,
): Promise<{ text: string; truncatedBytes: boolean }> {
  if (!res.body) {
    // Non-stream fallback: never materialize a body that declares itself
    // larger than the cap — read the Content-Length before arrayBuffer().
    const declaredRaw = res.headers.get("content-length");
    const declared = declaredRaw === null ? NaN : Number(declaredRaw);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return { text: "", truncatedBytes: true };
    }
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > maxBytes) {
      return {
        text: decodeBytes(buf.subarray(0, maxBytes), contentType),
        truncatedBytes: true,
      };
    }
    return { text: decodeBytes(buf, contentType), truncatedBytes: false };
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncatedBytes = false;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      if (total + value.byteLength > maxBytes) {
        const remaining = maxBytes - total;
        if (remaining > 0) chunks.push(value.subarray(0, remaining));
        truncatedBytes = true;
        await reader.cancel().catch(() => undefined);
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }

  const combined = Buffer.concat(chunks);
  return { text: decodeBytes(combined, contentType), truncatedBytes };
}

export function createReadUrlTool(deps: ReadUrlDeps = {}): HarnessTool<ReadUrlInput> {
  const injectedFetch = deps.fetchImpl;
  const lookupImpl =
    deps.lookupImpl ??
    ((hostname: string) => dns.lookup(hostname, { all: true }));

  return {
    name: "read_url",
    description:
      "公開Webページ（http/https）の内容を取得して読みやすいテキストで返す。公式ドキュメントやAPI仕様の確認に使用する。ローカル/プライベートIPへのアクセスは拒否される。",
    inputSchema: ReadUrlInputSchema,
    async execute(args, ctx) {
      if (ctx.abortSignal.aborted) {
        return { ok: false, output: "ERROR: read_url: aborted" };
      }
      const networkEgress = ctx.networkEgress ?? "deny";
      if (networkEgress !== "allow") {
        recordGateDecision(ctx.onGateDecision, "read_url", {
          state: "deny",
          gate: "network_egress",
          code: "egress_denied",
          reason: "network_egress=deny のため外部URLアクセスを拒否しました",
        });
        return {
          ok: false,
          output:
            "ERROR: read_url: outbound network egress is denied by default (network_egress=deny).",
        };
      }

      const maxChars = args.max_chars ?? READ_URL_DEFAULT_MAX_CHARS;
      const timeoutMs = args.timeout_ms ?? READ_URL_DEFAULT_TIMEOUT_MS;
      const ac = new AbortController();
      const onParentAbort = () => ac.abort();
      ctx.abortSignal.addEventListener("abort", onParentAbort, { once: true });
      const timer = setTimeout(() => ac.abort(), timeoutMs);

      try {
        let target = await assertSafeUrl(args.url, lookupImpl, ac.signal);
        let response: Response | null = null;
        const requestHeaders = {
          "User-Agent": "doppo-harness/0.6 (read_url)",
          Accept: "text/html, text/plain, text/markdown, application/json;q=0.9, */*;q=0.1",
        };

        for (let hop = 0; hop <= READ_URL_MAX_REDIRECTS; hop++) {
          const res = injectedFetch
            ? await injectedFetch(target.url.toString(), {
                method: "GET",
                redirect: "manual",
                signal: ac.signal,
                headers: requestHeaders,
              })
            : await pinnedHttpGet(target, requestHeaders, ac.signal);

          if (res.status >= 300 && res.status < 400) {
            const loc = res.headers.get("location");
            await res.body?.cancel().catch(() => undefined);
            if (!loc) {
              return {
                ok: false,
                output: `ERROR: read_url: redirect (${res.status}) missing Location header`,
              };
            }
            if (hop === READ_URL_MAX_REDIRECTS) {
              return {
                ok: false,
                output: `ERROR: read_url: too many redirects (>${READ_URL_MAX_REDIRECTS})`,
              };
            }
            const nextUrl = new URL(loc, target.url);
            target = await assertSafeUrl(nextUrl.toString(), lookupImpl, ac.signal);
            continue;
          }

          response = res;
          break;
        }

        if (!response) {
          return { ok: false, output: "ERROR: read_url: no response received" };
        }

        if (!response.ok) {
          await response.body?.cancel().catch(() => undefined);
          return {
            ok: false,
            output: `ERROR: read_url: HTTP ${response.status} ${response.statusText} (${target.url.toString()})`,
          };
        }

        const contentType = (response.headers.get("content-type") ?? "").toLowerCase();
        if (BINARY_CONTENT_TYPES.some((prefix) => contentType.startsWith(prefix))) {
          await response.body?.cancel().catch(() => undefined);
          return {
            ok: false,
            output: `ERROR: read_url: binary content-type "${contentType}" is not supported`,
          };
        }

        const { text: rawBody, truncatedBytes } = await readBoundedBody(
          response,
          READ_URL_MAX_BYTES,
          contentType,
        );

        let title = "";
        let bodyText = rawBody.replace(/^\uFEFF/, "");
        if (contentType.includes("text/html") || /^\s*<!doctype\s+html/i.test(bodyText)) {
          const parsed = htmlToReadableText(bodyText);
          title = parsed.title;
          bodyText = parsed.text;
        }

        const capped = capOutput(bodyText, maxChars);
        const headerLines = [
          `URL: ${target.url.toString()}`,
          `Status: ${response.status}`,
        ];
        if (title) headerLines.push(`Title: ${title}`);
        if (truncatedBytes) {
          headerLines.push(`Note: response body capped at ${READ_URL_MAX_BYTES} bytes`);
        }
        return {
          ok: true,
          output: `${headerLines.join("\n")}\n\n${capped.text || "(empty body)"}`,
        };
      } catch (err) {
        if (ctx.abortSignal.aborted) {
          return { ok: false, output: "ERROR: read_url: aborted" };
        }
        if (ac.signal.aborted) {
          return {
            ok: false,
            output: `ERROR: read_url: timed out after ${Math.round(timeoutMs / 1000)}s`,
          };
        }
        return {
          ok: false,
          output: `ERROR: read_url: ${err instanceof Error ? err.message : String(err)}`,
        };
      } finally {
        clearTimeout(timer);
        ctx.abortSignal.removeEventListener("abort", onParentAbort);
      }
    },
  };
}
