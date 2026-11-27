import { readFile } from "node:fs/promises";
import { type IncomingMessage, type Server, type ServerResponse, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { RULES, resolveOnline, scan } from "../core/index.js";

const UI = join(import.meta.dirname, "ui");
const STATIC: Record<string, [file: string, type: string]> = {
  "/": ["index.html", "text/html; charset=utf-8"],
  "/app.js": ["app.js", "text/javascript; charset=utf-8"],
  "/style.css": ["style.css", "text/css; charset=utf-8"],
};
// The page only loads its own files and talks to its own API; nothing from a scanned repo can run as script.
const SECURITY_HEADERS = {
  "content-security-policy":
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
  "cache-control": "no-store",
};
const MAX_RUNNING = 2;
const MAX_TARGET = 2048;

export interface ServeOptions {
  port: number;
  offline: boolean;
}

function send(res: ServerResponse, status: number, type: string, body: string | Buffer) {
  res.writeHead(status, { ...SECURITY_HEADERS, "content-type": type });
  res.end(body);
}
const json = (res: ServerResponse, status: number, value: unknown) => send(res, status, "application/json; charset=utf-8", JSON.stringify(value));

/**
 * Only this machine, through this server's own address. The Host check stops DNS rebinding (a web page whose
 * domain re-resolves to 127.0.0.1), and cross-site requests are refused so other sites cannot start scans.
 */
function allowed(req: IncomingMessage, port: number): boolean {
  const hosts = [`127.0.0.1:${port}`, `localhost:${port}`];
  if (!hosts.includes(req.headers.host ?? "")) return false;
  const origin = req.headers.origin;
  if (origin && !hosts.some((h) => origin === `http://${h}`)) return false;
  return req.headers["sec-fetch-site"] === undefined || ["same-origin", "none"].includes(String(req.headers["sec-fetch-site"]));
}

/**
 * The API also needs a custom header. Another site can only send one after a CORS preflight, which this server
 * never approves, so links, forms, images and browsers without Sec-Fetch-Site cannot start a scan.
 */
export const API_HEADER = "x-frisk-ui";

/** The local web UI: a page, its two static files, and GET /api/scan. Bound to 127.0.0.1 by `serve`. */
export function createFriskServer(options: ServeOptions): Server {
  let running = 0;
  const server = createServer((req, res) => {
    // Any error (a malformed URL, a missing UI file) answers this request instead of crashing the server.
    handle(req, res).catch(() => {
      if (!res.headersSent) json(res, 400, { error: "Bad request." });
      else res.destroy();
    });
  });
  async function handle(req: IncomingMessage, res: ServerResponse) {
    const port = (server.address() as AddressInfo | null)?.port;
    if (!port || !allowed(req, port)) return json(res, 403, { error: "Only the local Frisk page can use this server." });
    if (req.method !== "GET") return json(res, 405, { error: "Only GET is supported." });
    const url = new URL(req.url ?? "/", `http://127.0.0.1:${port}`);

    const asset = STATIC[url.pathname];
    if (asset) return send(res, 200, asset[1], await readFile(join(UI, asset[0])));
    if (url.pathname !== "/api/scan") return json(res, 404, { error: "Not found." });
    if (req.headers[API_HEADER] !== "1") return json(res, 403, { error: "Only the local Frisk page can use this server." });

    const target = url.searchParams.get("target")?.trim() ?? "";
    if (!target || target.length > MAX_TARGET) return json(res, 400, { error: "Give a GitHub URL or a folder path." });
    if (running >= MAX_RUNNING) return json(res, 429, { error: "Two scans are already running; try again in a moment." });
    running++;
    try {
      const patch = url.searchParams.get("patch") === "1";
      const report = await scan(target, RULES, {
        resolveVersions: patch && !options.offline ? resolveOnline : undefined,
        osv: options.offline ? null : undefined,
      });
      json(res, 200, report);
    } catch (err) {
      json(res, 400, { error: err instanceof Error ? err.message : String(err) });
    } finally {
      running--;
    }
  }
  return server;
}

/** Starts the local UI on 127.0.0.1 and resolves with its URL. */
export async function serve(options: ServeOptions): Promise<{ server: Server; url: string }> {
  const server = createFriskServer(options);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port, "127.0.0.1", resolve);
  });
  return { server, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/` };
}
