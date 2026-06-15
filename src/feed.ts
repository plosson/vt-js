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

/** Processes items from VT API feeds. */

import Bzip2 from "seek-bzip";

import { APIError } from "./error.ts";
import { VTObject } from "./object.ts";

import type { Client } from "./client.ts";

/** Feed types. */
export const FeedType = {
  FILES: "files",
  URLS: "urls",
  FILE_BEHAVIOURS: "file-behaviours",
} as const;

export type FeedType = (typeof FeedType)[keyof typeof FeedType];

const NEWLINE = 0x0a;

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Parses a "YYYYMMDDhhmm" feed timestamp into a UTC Date. */
function parseFeedTime(value: string): Date {
  if (!/^\d{12}$/.test(value)) {
    throw new Error(`invalid feed cursor time: ${value}`);
  }
  const year = Number(value.slice(0, 4));
  const month = Number(value.slice(4, 6));
  const day = Number(value.slice(6, 8));
  const hour = Number(value.slice(8, 10));
  const minute = Number(value.slice(10, 12));
  return new Date(Date.UTC(year, month - 1, day, hour, minute));
}

/** Formats a UTC Date as "YYYYMMDDhhmm". */
function formatFeedTime(date: Date): string {
  const p2 = (n: number) => String(n).padStart(2, "0");
  return (
    String(date.getUTCFullYear()).padStart(4, "0") +
    p2(date.getUTCMonth() + 1) +
    p2(date.getUTCDate()) +
    p2(date.getUTCHours()) +
    p2(date.getUTCMinutes())
  );
}

/**
 * Reads newline-delimited records from a buffer, emulating Python's
 * `io.BytesIO.readline`: each call returns the next line (with its trailing
 * newline, if any), and an empty array once the buffer is exhausted.
 */
class LineBuffer {
  private readonly bytes: Uint8Array;
  private pos = 0;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
  }

  readline(): Uint8Array {
    if (this.pos >= this.bytes.length) {
      return new Uint8Array(0);
    }
    const idx = this.bytes.indexOf(NEWLINE, this.pos);
    const end = idx === -1 ? this.bytes.length : idx + 1;
    const line = this.bytes.subarray(this.pos, end);
    this.pos = end;
    return line;
  }
}

/**
 * Represents a stream of objects received from VirusTotal in real time.
 *
 * Async-only; iterate with `for await`:
 *
 * ```ts
 * for await (const fileObj of client.feed(FeedType.FILES)) {
 *   console.log(fileObj.id);
 * }
 * ```
 *
 * See https://docs.virustotal.com/reference/file-feed
 */
export class Feed implements AsyncIterableIterator<VTObject> {
  /**
   * Number of consecutive missing batches tolerated before raising. Missing
   * batches can occur from time to time, so a small tolerance is sensible.
   */
  missingBatchesTolerance = 1;

  private readonly _client: Client;
  private readonly _type: FeedType;
  private _batch: LineBuffer | null = null;
  private _batchCursor = 0;
  private _count = 0;

  private _batchTime: Date;
  private _nextBatchTime: Date;
  private _batchSkip: number;

  private readonly _decoder = new TextDecoder("utf-8");

  constructor(client: Client, feedType: FeedType, cursor?: string) {
    this._client = client;
    this._type = feedType;

    if (cursor) {
      const idx = cursor.indexOf("-");
      const batchTimeStr = idx === -1 ? cursor : cursor.slice(0, idx);
      const batchSkipStr = idx === -1 ? "" : cursor.slice(idx + 1);
      this._batchTime = parseFeedTime(batchTimeStr);
      this._batchSkip = batchSkipStr ? parseInt(batchSkipStr, 10) : 0;
    } else {
      this._batchTime = new Date(Date.now() - 70 * 60 * 1000);
      this._batchSkip = 0;
    }
    this._nextBatchTime = this._batchTime;
  }

  private async _getBatch(batchTime: Date): Promise<LineBuffer> {
    // There's one batch per minute, identified by date in YYYYMMDDhhmm format.
    for (;;) {
      const response = await this._client.get(
        `/feeds/${this._type}/${formatFeedTime(batchTime)}`,
      );
      const error = await this._client.getError(response);
      if (!error) {
        const compressed = await response.readBytes();
        return new LineBuffer(Bzip2.decode(compressed));
      }
      if (error.code === "NotAvailableYet") {
        await sleep(60000);
      } else {
        throw error;
      }
    }
  }

  private async _getNextBatch(): Promise<void> {
    let missingBatches = 0;
    for (;;) {
      try {
        this._batchTime = this._nextBatchTime;
        this._nextBatchTime = new Date(this._nextBatchTime.getTime() + 60000);
        this._batch = await this._getBatch(this._batchTime);
        this._batchCursor = 0;
        return;
      } catch (error) {
        // The only acceptable error here is NotFoundError; if so, try the next
        // batch up to the configured tolerance.
        if (!(error instanceof APIError) || error.code !== "NotFoundError") {
          throw error;
        }
        missingBatches += 1;
        if (missingBatches > this.missingBatchesTolerance) {
          throw error;
        }
      }
    }
  }

  private _skip(n: number): void {
    for (let i = 0; i < n; i++) {
      this._batch?.readline();
      this._batchCursor += 1;
    }
  }

  [Symbol.asyncIterator](): AsyncIterableIterator<VTObject> {
    return this;
  }

  async next(): Promise<IteratorResult<VTObject>> {
    for (;;) {
      if (!this._batch) {
        await this._getNextBatch();
        this._skip(this._batchSkip);
        this._batchSkip = 0;
      }
      const nextItem = (this._batch as LineBuffer).readline();
      if (nextItem.length > 0) {
        this._count += 1;
        this._batchCursor += 1;
        const parsed = JSON.parse(this._decoder.decode(nextItem));
        return { done: false, value: VTObject.fromDict(parsed) };
      }
      this._batch = null;
    }
  }

  /**
   * Cursor indicating the last item retrieved from the feed. Can be used to
   * create a new Feed that continues where this one left off.
   */
  get cursor(): string {
    return `${formatFeedTime(this._batchTime)}-${this._batchCursor}`;
  }

  // Internal accessor mirroring vt-py's private field (used by tests).
  get _countValue(): number {
    return this._count;
  }
}
