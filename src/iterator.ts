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

/** Defines an async iterator to loop through VT API collections. */

import { VTObject } from "./object.ts";

type Dict = Record<string, unknown>;

/** Minimal client surface required by the iterator (avoids a circular dep). */
export interface IteratorClient {
  getJson(path: string, options?: { params?: Dict }): Promise<Dict>;
}

export interface IteratorOptions {
  params?: Dict;
  cursor?: string;
  limit?: number;
  batchSize?: number;
}

/**
 * Iterates over object collections returned by endpoints such as
 * `/files/{id}/comments` or `/intelligence/search`.
 *
 * Unlike vt-py, this iterator is async-only (JavaScript cannot block on a
 * promise). Use it with `for await ... of`:
 *
 * ```ts
 * const it = client.iterator("/comments", { batchSize: 20, limit: 200 });
 * for await (const comment of it) {
 *   console.log(comment.text);
 * }
 * console.log(it.cursor);
 * ```
 *
 * See https://docs.virustotal.com/reference/collections
 */
export class CollectionIterator implements AsyncIterableIterator<VTObject> {
  private readonly _client: IteratorClient;
  private readonly _path: string;
  private readonly _params: Dict;
  private readonly _batchSize: number;
  private readonly _limit: number | null;

  private _items: Dict[] = [];
  private _count = 0;
  private _serverCursor: string | null = null;
  private _batchCursor = 0;
  private _meta: Dict | null = null;

  constructor(client: IteratorClient, path: string, options: IteratorOptions = {}) {
    this._client = client;
    this._path = path;
    this._params = options.params ? { ...options.params } : {};
    this._batchSize = options.batchSize ?? 0;
    this._limit = options.limit ?? null;

    if ("cursor" in this._params) {
      throw new Error('Do not pass "cursor" as a path param');
    }
    if ("limit" in this._params) {
      throw new Error('Do not pass "limit" as a path param');
    }

    if (options.cursor) {
      const idx = options.cursor.lastIndexOf("-");
      const serverCursor = idx === -1 ? "" : options.cursor.slice(0, idx);
      const batchCursor = idx === -1 ? options.cursor : options.cursor.slice(idx + 1);
      if (!serverCursor) {
        throw new Error("invalid cursor");
      }
      if (!/^[+-]?\d+$/.test(batchCursor.trim())) {
        throw new Error("invalid cursor");
      }
      this._serverCursor = serverCursor;
      this._batchCursor = parseInt(batchCursor, 10);
    }
  }

  private _buildParams(): Dict {
    const params: Dict = { ...this._params };
    if (this._serverCursor) {
      params.cursor = this._serverCursor;
    }
    if (this._batchSize) {
      params.limit = this._batchSize;
    }
    return params;
  }

  private _parseResponse(
    jsonResp: Dict,
    batchCursor: number,
  ): [Dict[], Dict] {
    if (!Array.isArray(jsonResp.data)) {
      throw new Error(`${this._path} is not a collection`);
    }
    const meta = (jsonResp.meta as Dict | undefined) ?? {};
    const items = (jsonResp.data as Dict[]).slice(batchCursor);
    return [items, meta];
  }

  private async _getBatch(batchCursor = 0): Promise<[Dict[], Dict]> {
    const jsonResp = await this._client.getJson(this._path, {
      params: this._buildParams(),
    });
    return this._parseResponse(jsonResp, batchCursor);
  }

  [Symbol.asyncIterator](): AsyncIterableIterator<VTObject> {
    return this;
  }

  async next(): Promise<IteratorResult<VTObject>> {
    if (this._limit !== null && this._count === this._limit) {
      return { done: true, value: undefined };
    }
    if (this._items.length === 0 && (this.cursor || this._count === 0)) {
      const [items, meta] = await this._getBatch();
      this._items = items;
      this._meta = meta;
      this._serverCursor = (this._meta.cursor as string | undefined) ?? null;
      delete this._meta.cursor;
      this._batchCursor = 0;
    }
    if (this._items.length === 0 && !this._serverCursor) {
      return { done: true, value: undefined };
    }
    const item = this._items.shift() as Dict;
    this._count += 1;
    this._batchCursor += 1;
    return { done: false, value: VTObject.fromDict(item) };
  }

  /**
   * Cursor indicating the last returned object. Can be used to create a new
   * iterator that resumes where this one left off.
   */
  get cursor(): string | null {
    if (!this._serverCursor || !this._count) {
      return null;
    }
    return `${this._serverCursor}-${this._batchCursor}`;
  }

  /** Meta information (the cursor is excluded, it's exposed as a property). */
  async meta(): Promise<Dict> {
    if (this._meta === null) {
      const [items, meta] = await this._getBatch();
      this._items = items;
      this._meta = meta;
      this._serverCursor = (this._meta.cursor as string | undefined) ?? null;
      delete this._meta.cursor;
      this._batchCursor = 0;
    }
    return this._meta;
  }

  // Internal accessors mirroring vt-py's private fields (used by tests).
  get _countValue(): number {
    return this._count;
  }
  get _batchCursorValue(): number {
    return this._batchCursor;
  }
}
