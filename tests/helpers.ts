// Test helpers: a minimal mock HTTP server mirroring pytest_httpserver's
// ordered-request behaviour used by the vt-py test suite.

import { Client } from "../src/index.ts";

type Server = ReturnType<typeof Bun.serve>;

export interface MockResponse {
  body: string | Uint8Array;
  status?: number;
  contentType?: string;
}

export interface ExpectedRequest {
  path: string;
  method?: string;
  response: MockResponse;
}

/** A mock server that replies to ordered, path-matched requests in sequence. */
export class MockServer {
  private readonly _ordered: ExpectedRequest[] = [];
  private _server: Server | null = null;
  readonly received: {
    method: string;
    path: string;
    headers: Headers;
    body: string;
  }[] = [];

  /** Queues an ordered expectation. Requests are matched in insertion order. */
  expectOrdered(path: string, response: MockResponse, method = "GET"): this {
    this._ordered.push({ path, method, response });
    return this;
  }

  start(): void {
    this._server = Bun.serve({
      port: 0,
      fetch: async (req) => {
        const url = new URL(req.url);
        this.received.push({
          method: req.method,
          path: url.pathname,
          headers: req.headers,
          body: await req.text(),
        });

        const idx = this._ordered.findIndex(
          (e) =>
            e.path === url.pathname &&
            (e.method ?? "GET") === req.method,
        );
        if (idx === -1) {
          return new Response(`unexpected request: ${req.method} ${url.pathname}`, {
            status: 500,
          });
        }
        const [expectation] = this._ordered.splice(idx, 1);
        const r = expectation!.response;
        return new Response(r.body, {
          status: r.status ?? 200,
          headers: {
            "content-type": r.contentType ?? "application/json",
          },
        });
      },
    });
  }

  get host(): string {
    if (!this._server) {
      throw new Error("server not started");
    }
    return `http://localhost:${this._server.port}`;
  }

  newClient(): Client {
    return new Client("dummy_api_key", { host: this.host, timeout: 500 });
  }

  stop(): void {
    this._server?.stop(true);
    this._server = null;
  }
}

export function jsonResponse(value: unknown, status = 200): MockResponse {
  return { body: JSON.stringify(value), status, contentType: "application/json" };
}

export function bz2Response(base64: string): MockResponse {
  return {
    body: Buffer.from(base64, "base64"),
    status: 200,
    contentType: "application/octet-stream",
  };
}
