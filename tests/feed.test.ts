// Ported from vt-py tests/test_feed.py.
// bz2 fixtures were produced with Python's bz2.compress (seek-bzip decodes them).

import { afterEach, describe, expect, test } from "bun:test";

import { APIError, FeedType } from "../src/index.ts";
import { bz2Response, jsonResponse, MockServer } from "./helpers.ts";

const BATCH_1 =
  "QlpoOTFBWSZTWWMafnkAADvbgAAQUAQ4EAAAhyZGKiAAVEeqAAAaDalDTDRMR6kKiJDjjHYlBWzuXGRQgqZR0aPRjgmMGHEIIKeKESo4U8qQPi7kinChIMY0/PI=";
const BATCH_2 =
  "QlpoOTFBWSZTWbdGuXkAABObgFAEBBAAAIcmRiogADFNMjExMQanqZHqANDhki8oSsRWFkPrhmidigjt64aPP8XckU4UJC3Rrl5A";
const MISS_1 =
  "QlpoOTFBWSZTWbH8p+IAABObgFAEIBAAAIcmRiogADFNMjExMQanqZHqANDhki8oSsRWFkPrhmidigjt64aPP8XckU4UJCx/KfiA";
const MISS_2 =
  "QlpoOTFBWSZTWbOVUmsAABObgFAEEBAAAIcmRiogADFNMjExMQanqZHqANDhki8oSsRWFkPrhmidigjt64aPP8XckU4UJCzlVJrA";

let server: MockServer;
afterEach(() => server?.stop());

function feedResponse(): MockServer {
  server = new MockServer();
  server.expectOrdered("/api/v3/feeds/files/200102030405", bz2Response(BATCH_1));
  server.expectOrdered("/api/v3/feeds/files/200102030406", bz2Response(BATCH_2));
  server.start();
  return server;
}

function feedResponseMissing(): MockServer {
  server = new MockServer();
  server.expectOrdered("/api/v3/feeds/files/200102030405", bz2Response(MISS_1));
  server.expectOrdered(
    "/api/v3/feeds/files/200102030406",
    jsonResponse({ error: { code: "NotFoundError" } }, 404),
  );
  server.expectOrdered(
    "/api/v3/feeds/files/200102030407",
    jsonResponse({ error: { code: "NotFoundError" } }, 404),
  );
  server.expectOrdered("/api/v3/feeds/files/200102030408", bz2Response(MISS_2));
  server.start();
  return server;
}

describe("Feed", () => {
  test("next", async () => {
    const client = feedResponse().newClient();
    const feed = client.feed(FeedType.FILES, "200102030405");

    let obj = (await feed.next()).value!;
    expect(obj.type).toBe("file");
    expect(obj.id).toBe("dummy_file_id_1");

    obj = (await feed.next()).value!;
    expect(obj.id).toBe("dummy_file_id_2");

    obj = (await feed.next()).value!;
    expect(obj.id).toBe("dummy_file_id_3");

    obj = (await feed.next()).value!;
    expect(obj.id).toBe("dummy_file_id_4");
    expect(feed._countValue).toBe(4);
  });

  test.each([0, 1, 2])("tolerance to missing packages (tolerance=%i)", async (tolerance) => {
    const missingBatches = 2; // consecutive missing batches in fixture
    const client = feedResponseMissing().newClient();
    const feed = client.feed(FeedType.FILES, "200102030405");
    feed.missingBatchesTolerance = tolerance;

    let obj = (await feed.next()).value!;
    expect(obj.id).toBe("dummy_file_id_1");

    // Exceptions raised == number of missing batches minus the tolerance.
    for (let i = 0; i < missingBatches - tolerance; i++) {
      let caught: APIError | null = null;
      try {
        await feed.next();
      } catch (e) {
        caught = e as APIError;
      }
      expect(caught).toBeInstanceOf(APIError);
      expect(caught!.code).toBe("NotFoundError");
    }

    obj = (await feed.next()).value!;
    expect(obj.id).toBe("dummy_file_id_2");
    expect(feed._countValue).toBe(2);
  });

  test.each([
    [1, "200102030405-1"],
    [2, "200102030405-2"],
    [3, "200102030405-3"],
    [4, "200102030406-1"],
  ])("cursor after %i iterations", async (iters, expected) => {
    const client = feedResponse().newClient();
    const feed = client.feed(FeedType.FILES, "200102030405");
    for (let i = 0; i < (iters as number); i++) {
      await feed.next();
    }
    expect(feed.cursor).toBe(expected);
  });

  test.each([
    ["200102030405-0", "dummy_file_id_1"],
    ["200102030405-1", "dummy_file_id_2"],
    ["200102030405-2", "dummy_file_id_3"],
    ["200102030405-3", "dummy_file_id_4"],
  ])("skip with cursor %s yields %s", async (cursor, expectedId) => {
    const client = feedResponse().newClient();
    const feed = client.feed(FeedType.FILES, cursor as string);
    const obj = (await feed.next()).value!;
    expect(obj.id).toBe(expectedId);
  });
});
