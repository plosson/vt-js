// Copyright © 2019 The vt-py authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

/** Main object to interact with the VT API. */

import { APIError } from "./error.ts";
import { Feed, type FeedType } from "./feed.ts";
import { CollectionIterator } from "./iterator.ts";
import { VTObject } from "./object.ts";

export const VERSION = "0.2.0";

type Dict = Record<string, unknown>;

const API_HOST = "https://www.virustotal.com";
const ENDPOINT_PREFIX = "/api/v3";
// The UA must contain "gzip" for AppEngine to serve gzipped responses to
// non-standard user agents. See the vt-py client for the original rationale.
const USER_AGENT_FMT = (agent: string) => `${agent}; vt-js ${VERSION}; gzip`;

/** Generates the object ID for a URL. */
export function urlId(url: string): string {
  return Buffer.from(url, "utf-8").toString("base64url").replace(/=+$/, "");
}

/** A file to scan: either a path string, or a Blob/File. */
export type FileInput = string | Blob;

/**
 * Common file relationship names (used by {@link Client.fileRelationship}).
 * Any string is also accepted — this union only drives autocompletion.
 */
export type FileRelationship =
  | "contacted_domains"
  | "contacted_ips"
  | "contacted_urls"
  | "embedded_domains"
  | "embedded_ips"
  | "embedded_urls"
  | "dropped_files"
  | "bundled_files"
  | "compressed_parents"
  | "execution_parents"
  | "similar_files"
  | "pe_resource_parents"
  | "pe_resource_children"
  | "comments"
  | "votes"
  | "behaviours"
  | "graphs";

/** Accepted raw request body types. */
export type RequestBody =
  | string
  | Blob
  | FormData
  | URLSearchParams
  | ArrayBuffer
  | Uint8Array;

function basename(path: string): string {
  const parts = path.split(/[/\\]/);
  return parts[parts.length - 1] || path;
}

/** Fills "{}" placeholders in a path with the provided positional arguments. */
function formatPath(path: string, args: unknown[] = []): string {
  let i = 0;
  return path.replace(/\{\}/g, () => {
    if (i >= args.length) {
      throw new Error("Not enough arguments to fill all placeholders in path");
    }
    return String(args[i++]);
  });
}

async function sleep(ms: number): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Wraps a `fetch` Response. The body is buffered on first access so that it can
 * be read multiple times (e.g. as JSON and then as text during error parsing),
 * mirroring aiohttp's cached responses.
 */
export class ClientResponse {
  private readonly _resp: Response;
  private _buffer: ArrayBuffer | null = null;
  private _text: string | null = null;

  constructor(resp: Response) {
    this._resp = resp;
  }

  get status(): number {
    return this._resp.status;
  }

  get ok(): boolean {
    return this._resp.ok;
  }

  get headers(): Headers {
    return this._resp.headers;
  }

  get url(): string {
    return this._resp.url;
  }

  /** Content type without parameters (e.g. "application/json"). */
  get contentType(): string {
    return (this._resp.headers.get("content-type") ?? "").split(";")[0]!.trim();
  }

  private async _readBuffer(): Promise<ArrayBuffer> {
    if (this._buffer === null) {
      this._buffer = await this._resp.arrayBuffer();
    }
    return this._buffer;
  }

  async readBytes(): Promise<Uint8Array> {
    return new Uint8Array(await this._readBuffer());
  }

  async text(): Promise<string> {
    if (this._text === null) {
      this._text = new TextDecoder().decode(await this._readBuffer());
    }
    return this._text;
  }

  async json<T = Dict>(): Promise<T> {
    return JSON.parse(await this.text()) as T;
  }
}

export interface ClientOptions {
  /** A string that identifies your application. */
  agent?: string;
  /** Defaults to https://www.virustotal.com; can be changed for testing. */
  host?: string;
  /** Seconds to wait before a request times out (300 by default). */
  timeout?: number;
  /** Proxy URL to use for requests. */
  proxy?: string;
  /** Extra headers to send with every request. */
  headers?: Record<string, string>;
  /** Whether to verify the certificate in SSL connections (true by default). */
  verifySsl?: boolean;
}

export interface RequestOptions {
  /** Positional arguments filling "{}" placeholders in the path. */
  pathArgs?: unknown[];
  /** Query string parameters. */
  params?: Dict;
}

export interface BodyRequestOptions {
  pathArgs?: unknown[];
  /** Raw request body. */
  data?: RequestBody;
  /** Object serialized to JSON as the request body. */
  jsonData?: Dict;
}

export interface IteratorRequestOptions {
  pathArgs?: unknown[];
  params?: Dict;
  cursor?: string;
  limit?: number;
  batchSize?: number;
}

export interface ScanOptions {
  /** If true, resolve only once the analysis has completed. */
  waitForCompletion?: boolean;
}

/** Client for interacting with VirusTotal. */
export class Client {
  private readonly _host: string;
  private readonly _apikey: string;
  private readonly _agent: string;
  private readonly _timeout: number;
  private readonly _proxy: string | undefined;
  private readonly _userHeaders: Record<string, string> | undefined;
  private readonly _verifySsl: boolean;

  constructor(apikey: string, options: ClientOptions = {}) {
    if (typeof apikey !== "string") {
      throw new Error("API key must be a string");
    }
    if (!apikey) {
      throw new Error("API key can not be an empty string");
    }

    this._host = options.host ?? API_HOST;
    this._apikey = apikey;
    this._agent = options.agent ?? "unknown";
    this._timeout = options.timeout ?? 300;
    this._proxy = options.proxy;
    this._userHeaders = options.headers;
    this._verifySsl = options.verifySsl ?? true;
  }

  private _defaultHeaders(): Record<string, string> {
    return {
      "X-Apikey": this._apikey,
      "User-Agent": USER_AGENT_FMT(this._agent),
      ...this._userHeaders,
    };
  }

  private _buildUrl(path: string, pathArgs?: unknown[], params?: Dict): string {
    let url = formatPath(path, pathArgs);
    if (!url.startsWith("http")) {
      url = this._host + ENDPOINT_PREFIX + url;
    }
    if (params) {
      const u = new URL(url);
      for (const [key, value] of Object.entries(params)) {
        if (value !== undefined && value !== null) {
          u.searchParams.set(key, String(value));
        }
      }
      url = u.toString();
    }
    return url;
  }

  private async _fetch(
    method: string,
    url: string,
    opts: { data?: RequestBody; json?: Dict; headers?: Record<string, string> } = {},
  ): Promise<Response> {
    const headers: Record<string, string> = {
      ...this._defaultHeaders(),
      ...opts.headers,
    };

    let body: RequestBody | undefined;
    if (opts.json !== undefined) {
      body = JSON.stringify(opts.json);
      headers["Content-Type"] = "application/json";
    } else if (opts.data !== undefined) {
      body = opts.data;
    }

    const init: RequestInit & { proxy?: string; tls?: { rejectUnauthorized: boolean } } = {
      method,
      headers,
      body,
      signal: AbortSignal.timeout(this._timeout * 1000),
    };
    if (this._proxy) {
      init.proxy = this._proxy;
    }
    if (!this._verifySsl) {
      init.tls = { rejectUnauthorized: false };
    }
    return fetch(url, init);
  }

  async close(): Promise<void> {
    // No persistent session to release when using fetch; kept for API symmetry.
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  private extractData(jsonResponse: Dict): unknown {
    if (!("data" in jsonResponse)) {
      throw new Error("response does not returns a data field");
    }
    return jsonResponse.data;
  }

  private async responseToJson(response: ClientResponse): Promise<Dict> {
    const error = await this.getError(response);
    if (error) {
      throw error;
    }
    return response.json();
  }

  private async responseToObject(response: ClientResponse): Promise<VTObject> {
    const jsonResponse = await this.responseToJson(response);
    try {
      return VTObject.fromDict(this.extractData(jsonResponse));
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      throw new Error(`response is not an object: ${message}`);
    }
  }

  /**
   * Given a response, returns an APIError if the backend returned an error, or
   * null otherwise.
   */
  async getError(response: ClientResponse): Promise<APIError | null> {
    if (response.status === 200) {
      return null;
    }
    if (response.status >= 400 && response.status <= 499) {
      if (response.contentType === "application/json") {
        const jsonResponse = await response.json();
        const error = jsonResponse.error as { code: string; message?: string } | undefined;
        if (error) {
          return APIError.fromDict(error);
        }
      }
      return new APIError("ClientError", await response.text());
    }
    return new APIError("ServerError", await response.text());
  }

  // --- Low-level HTTP verbs -------------------------------------------------

  async get(path: string, options: RequestOptions = {}): Promise<ClientResponse> {
    const url = this._buildUrl(path, options.pathArgs, options.params);
    return new ClientResponse(await this._fetch("GET", url));
  }

  async delete(path: string, options: BodyRequestOptions = {}): Promise<ClientResponse> {
    const url = this._buildUrl(path, options.pathArgs);
    return new ClientResponse(
      await this._fetch("DELETE", url, { data: options.data, json: options.jsonData }),
    );
  }

  async patch(path: string, options: BodyRequestOptions = {}): Promise<ClientResponse> {
    const url = this._buildUrl(path, options.pathArgs);
    return new ClientResponse(
      await this._fetch("PATCH", url, { data: options.data, json: options.jsonData }),
    );
  }

  async post(path: string, options: BodyRequestOptions = {}): Promise<ClientResponse> {
    const url = this._buildUrl(path, options.pathArgs);
    return new ClientResponse(
      await this._fetch("POST", url, { data: options.data, json: options.jsonData }),
    );
  }

  // --- Higher-level helpers -------------------------------------------------

  async getJson(path: string, options: RequestOptions = {}): Promise<Dict> {
    const response = await this.get(path, options);
    return this.responseToJson(response);
  }

  async getData(path: string, options: RequestOptions = {}): Promise<unknown> {
    const jsonResponse = await this.getJson(path, options);
    return this.extractData(jsonResponse);
  }

  async getObject(path: string, options: RequestOptions = {}): Promise<VTObject> {
    const response = await this.get(path, options);
    return this.responseToObject(response);
  }

  async postObject(
    path: string,
    obj: VTObject,
    options: { pathArgs?: unknown[] } = {},
  ): Promise<VTObject> {
    const response = await this.post(path, {
      pathArgs: options.pathArgs,
      jsonData: { data: obj.toDict() },
    });
    return this.responseToObject(response);
  }

  async patchObject(
    path: string,
    obj: VTObject,
    options: { pathArgs?: unknown[] } = {},
  ): Promise<VTObject> {
    const response = await this.patch(path, {
      pathArgs: options.pathArgs,
      jsonData: { data: obj.toDict(true) },
    });
    return this.responseToObject(response);
  }

  // --- Collections & feeds --------------------------------------------------

  iterator(path: string, options: IteratorRequestOptions = {}): CollectionIterator {
    const fullUrl = this._buildUrl(path, options.pathArgs);
    return new CollectionIterator(this, fullUrl, {
      params: options.params,
      cursor: options.cursor,
      limit: options.limit,
      batchSize: options.batchSize,
    });
  }

  feed(feedType: FeedType, cursor?: string): Feed {
    return new Feed(this, feedType, cursor);
  }

  // --- File convenience helpers ---------------------------------------------

  /**
   * Fetches a file object by hash (SHA-256, SHA-1 or MD5).
   * Thin wrapper over `getObject("/files/{}")`.
   */
  async getFile(
    hash: string,
    options: Omit<RequestOptions, "pathArgs"> = {},
  ): Promise<VTObject> {
    return this.getObject("/files/{}", { ...options, pathArgs: [hash] });
  }

  /**
   * Iterates a file's related objects, e.g. "contacted_domains",
   * "dropped_files" or "similar_files". Any relationship name is accepted; the
   * common ones are suggested via {@link FileRelationship}.
   */
  fileRelationship(
    hash: string,
    relationship: FileRelationship | (string & {}),
    options: Omit<IteratorRequestOptions, "pathArgs"> = {},
  ): CollectionIterator {
    return this.iterator("/files/{}/{}", {
      ...options,
      pathArgs: [hash, relationship],
    });
  }

  /** Iterates the sandbox behaviour reports for a file. */
  fileBehaviours(
    hash: string,
    options: Omit<IteratorRequestOptions, "pathArgs"> = {},
  ): CollectionIterator {
    return this.iterator("/files/{}/behaviours", { ...options, pathArgs: [hash] });
  }

  /**
   * Returns the merged sandbox behaviour summary for a file (processes,
   * registry keys, network traffic, MITRE ATT&CK techniques, ...).
   */
  async fileBehaviourSummary(hash: string): Promise<unknown> {
    return this.getData("/files/{}/behaviour_summary", { pathArgs: [hash] });
  }

  // --- Scanning -------------------------------------------------------------

  private async _toFilePart(
    file: FileInput,
  ): Promise<{ blob: Blob; filename: string }> {
    if (typeof file === "string") {
      return { blob: Bun.file(file), filename: basename(file) };
    }
    const name = (file as File).name;
    return { blob: file, filename: name ? basename(name) : "unknown" };
  }

  private async _scanFile(
    file: FileInput,
    uploadUrlEndpoint: string,
    waitForCompletion: boolean,
    privatePath: boolean,
  ): Promise<VTObject> {
    const { blob, filename } = await this._toFilePart(file);
    const form = new FormData();
    form.append("file", blob, filename);

    const uploadUrl = (await this.getData(uploadUrlEndpoint)) as string;
    const response = await this.post(uploadUrl, { data: form });
    let analysis = await this.responseToObject(response);

    if (waitForCompletion) {
      analysis = await this._waitForAnalysisCompletion(analysis, privatePath);
    }
    return analysis;
  }

  async scanFile(file: FileInput, options: ScanOptions = {}): Promise<VTObject> {
    return this._scanFile(
      file,
      "/files/upload_url",
      options.waitForCompletion ?? false,
      false,
    );
  }

  async scanFilePrivate(file: FileInput, options: ScanOptions = {}): Promise<VTObject> {
    return this._scanFile(
      file,
      "/private/files/upload_url",
      options.waitForCompletion ?? false,
      true,
    );
  }

  private async _scanUrl(
    url: string,
    endpoint: string,
    waitForCompletion: boolean,
  ): Promise<VTObject> {
    const form = new FormData();
    form.append("url", url);

    const response = await this.post(endpoint, { data: form });
    let analysis = await this.responseToObject(response);

    if (waitForCompletion) {
      analysis = await this._waitForAnalysisCompletion(analysis, false);
    }
    return analysis;
  }

  async scanUrl(url: string, options: ScanOptions = {}): Promise<VTObject> {
    return this._scanUrl(url, "/urls", options.waitForCompletion ?? false);
  }

  async scanUrlPrivate(url: string, options: ScanOptions = {}): Promise<VTObject> {
    return this._scanUrl(url, "/private/urls", options.waitForCompletion ?? false);
  }

  private async _waitForAnalysisCompletion(
    analysis: VTObject,
    privatePath = false,
  ): Promise<VTObject> {
    for (;;) {
      if (privatePath) {
        analysis = await this.getObject("/private/analyses/{}", {
          pathArgs: [analysis.id],
        });
      } else {
        analysis = await this.getObject("/analyses/{}", { pathArgs: [analysis.id] });
      }
      if (analysis.status === "completed") {
        break;
      }
      await sleep(20000);
    }
    return analysis;
  }

  async waitForAnalysisCompletion(
    analysis: VTObject,
    privatePath = false,
  ): Promise<VTObject> {
    return this._waitForAnalysisCompletion(analysis, privatePath);
  }

  // --- Downloads ------------------------------------------------------------

  private async _download(endpoint: string, dest: string): Promise<void> {
    const raw = await this._fetch("GET", this._buildUrl(endpoint));
    const response = new ClientResponse(raw);
    const error = await this.getError(response);
    if (error) {
      throw error;
    }
    // On success getError doesn't touch the body, so it can be streamed to disk.
    await Bun.write(dest, raw);
  }

  /** Downloads a file given its hash (SHA-256, SHA-1 or MD5) to a path. */
  async downloadFile(fileHash: string, dest: string): Promise<void> {
    await this._download(`/files/${fileHash}/download`, dest);
  }

  /** Creates a zip bundle with one or more files and downloads it to a path. */
  async downloadZipFiles(
    hashes: string[],
    dest: string,
    options: { password?: string; sleepTime?: number } = {},
  ): Promise<void> {
    const sleepTime = options.sleepTime ?? 20;
    const data: Dict = { hashes };
    if (options.password) {
      data.password = options.password;
    }

    const response = await this.post("/intelligence/zip_files", {
      data: JSON.stringify({ data }),
    });
    let error = await this.getError(response);
    if (error) {
      throw error;
    }

    let resData = (await response.json()).data as {
      id: string;
      attributes: { status: string };
    };

    while (resData.attributes.status === "creating" || resData.attributes.status === "starting") {
      await sleep(sleepTime * 1000);
      const r = await this.get(`/intelligence/zip_files/${resData.id}`);
      error = await this.getError(r);
      if (error) {
        throw error;
      }
      resData = (await r.json()).data as { id: string; attributes: { status: string } };
    }

    if (resData.attributes.status !== "finished") {
      throw new APIError(
        "ServerError",
        `Error when creating zip file: ${resData.attributes.status}`,
      );
    }

    await this._download(`/intelligence/zip_files/${resData.id}/download`, dest);
  }
}
