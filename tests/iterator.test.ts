// Ported from vt-py tests/test_iterator.py.

import { afterEach, describe, expect, test } from "bun:test";

import { APIError } from "../src/index.ts";
import { jsonResponse, MockServer } from "./helpers.ts";

let server: MockServer;

afterEach(() => server?.stop());

function withIteratorResponse(): MockServer {
  server = new MockServer();
  server.expectOrdered(
    "/api/v3/dummy_collection/foo",
    jsonResponse({
      data: [
        { id: "dummy_id_1", type: "dummy_type", attributes: { order: 0 } },
        { id: "dummy_id_2", type: "dummy_type", attributes: { order: 0 } },
        { id: "dummy_id_3", type: "dummy_type", attributes: { order: 0 } },
      ],
      meta: { cursor: "3", total_hits: 200 },
    }),
  );
  server.expectOrdered(
    "/api/v3/dummy_collection/foo",
    jsonResponse({
      data: [
        { id: "dummy_id_4", type: "dummy_type", attributes: { order: 0 } },
        {
          id: "dummy_id_5",
          type: "dummy_type",
          error: { code: "NotFoundError", message: "item not found." },
        },
      ],
    }),
  );
  server.start();
  return server;
}

describe("CollectionIterator", () => {
  test("next with limit higher than total", async () => {
    const client = withIteratorResponse().newClient();
    const it = client.iterator("/dummy_collection/foo", { limit: 10, batchSize: 3 });

    expect((await it.next()).value!.id).toBe("dummy_id_1");
    expect((await it.next()).value!.id).toBe("dummy_id_2");
    expect(it._batchCursorValue).toBe(2);

    let last: any = null;
    let i = 0;
    for await (const obj of it) {
      expect(obj.id).toBe(`dummy_id_${i + 3}`);
      if (obj.id === "dummy_id_5") {
        expect((obj.error as any).code).toBe("NotFoundError");
      } else {
        expect(obj.order).toBe(0);
        expect(obj.error).toBeNull();
      }
      last = obj;
      i += 1;
    }

    expect(last.id).toBe("dummy_id_5");
    expect(it._countValue).toBe(5);
    expect(it._batchCursorValue).toBe(2);

    expect((await it.next()).done).toBe(true);
  });

  test("next with limit smaller than total", async () => {
    const client = withIteratorResponse().newClient();
    const it = client.iterator("/dummy_collection/foo", { limit: 3 });

    expect((await it.next()).value!.id).toBe("dummy_id_1");
    expect((await it.next()).value!.id).toBe("dummy_id_2");

    let last: any = null;
    let i = 0;
    for await (const obj of it) {
      expect(obj.id).toBe(`dummy_id_${i + 3}`);
      last = obj;
      i += 1;
    }

    expect(last.id).toBe("dummy_id_3");
    expect(it._countValue).toBe(3);
    expect((await it.next()).done).toBe(true);
  });

  test("meta and cursor", async () => {
    const client = withIteratorResponse().newClient();
    const it = client.iterator("/dummy_collection/foo", { limit: 10, batchSize: 3 });

    expect(await it.meta()).toEqual({ total_hits: 200 });
    // Accessing meta loads the first batch, but cursor stays null until we
    // start iterating.
    expect(it.cursor).toBeNull();

    expect((await it.next()).value!.id).toBe("dummy_id_1");
    expect(it._batchCursorValue).toBe(1);
    expect(it.cursor).toBeTruthy();

    let last: any = null;
    let i = 0;
    for await (const obj of it) {
      expect(obj.id).toBe(`dummy_id_${i + 2}`);
      last = obj;
      i += 1;
    }

    expect(last.id).toBe("dummy_id_5");
    expect(it._countValue).toBe(5);
    expect(it._batchCursorValue).toBe(2);
    expect((await it.next()).done).toBe(true);
  });

  test("API errors propagate while iterating", async () => {
    const expectedError = {
      data: { error: "InvalidArgumentError", message: "Invalid args" },
    };
    server = new MockServer();
    server.expectOrdered("/api/v3/dummy_collection/foo", jsonResponse(expectedError, 400));
    server.start();

    const client = server.newClient();
    const it = client.iterator("/dummy_collection/foo", { limit: 10, batchSize: 3 });

    let caught: APIError | null = null;
    try {
      for await (const _ of it) {
        // consume
      }
    } catch (e) {
      caught = e as APIError;
    }
    expect(caught).toBeInstanceOf(APIError);
    expect(caught!.code).toBe("ClientError");
    expect(JSON.parse(caught!.message).data).toEqual(expectedError.data);
  });
});
