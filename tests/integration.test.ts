// Live integration tests against the real VirusTotal API.
//
// These run ONLY when VT_API_KEY is present (in .env or the environment);
// otherwise they skip, so the default `bun test` stays offline and fast.
// All operations here are read-only lookups against well-known public objects.

import { describe, expect, test } from "bun:test";

import { APIError, Client, urlId, VTObject } from "../src/index.ts";

const apiKey = Bun.env.VT_API_KEY;
const delayMs = Number(Bun.env.VT_TEST_DELAY_MS ?? 0);
const TIMEOUT = 60_000;

// EICAR anti-malware test file — a stable, always-present public sample.
const EICAR_SHA256 =
  "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

const live = describe.skipIf(!apiKey);

live("VirusTotal live API (read-only)", () => {
  // Guard construction: the describe body is still evaluated when skipped, so
  // building the client unconditionally would throw without a key (e.g. in CI).
  const client = apiKey
    ? new Client(apiKey, { agent: "ke-vt-integration-tests" })
    : (undefined as unknown as Client);

  // Pace requests between tests for public keys (no-op when delayMs is 0).
  let first = true;
  async function pace(): Promise<void> {
    if (first) {
      first = false;
      return;
    }
    if (delayMs > 0) {
      await sleep(delayMs);
    }
  }

  test(
    "getObject on a known file (EICAR) + date coercion",
    async () => {
      await pace();
      const obj = await client.getObject("/files/{}", { pathArgs: [EICAR_SHA256] });
      expect(obj.type).toBe("file");
      expect(obj.id).toBe(EICAR_SHA256);
      expect(typeof obj.last_analysis_stats).toBe("object");

      // Date attributes must surface as Date instances (the Proxy coercion).
      const raw = obj.get("last_analysis_date");
      if (raw != null) {
        expect(obj.last_analysis_date).toBeInstanceOf(Date);
        expect((obj.last_analysis_date as Date).getTime()).toBe(
          (raw as number) * 1000,
        );
      }
    },
    TIMEOUT,
  );

  test(
    "getObject on a domain",
    async () => {
      await pace();
      const obj = await client.getObject("/domains/{}", { pathArgs: ["google.com"] });
      expect(obj.type).toBe("domain");
      expect(obj.id).toBe("google.com");
    },
    TIMEOUT,
  );

  test(
    "getObject on an IP address",
    async () => {
      await pace();
      const obj = await client.getObject("/ip_addresses/{}", { pathArgs: ["8.8.8.8"] });
      expect(obj.type).toBe("ip_address");
      expect(obj.id).toBe("8.8.8.8");
    },
    TIMEOUT,
  );

  test(
    "getObject on a URL via urlId",
    async () => {
      await pace();
      // urlId() produces the base64url address accepted in the request path.
      // VT returns the URL object whose canonical id is the SHA-256 of the URL,
      // so a successful lookup (type === "url") proves urlId() addressed it.
      const id = urlId("http://www.google.com/");
      const obj = await client.getObject("/urls/{}", { pathArgs: [id] });
      expect(obj.type).toBe("url");
      expect(obj.id).toMatch(/^[0-9a-f]{64}$/);
    },
    TIMEOUT,
  );

  test(
    "iterator over a file's comments (limited)",
    async () => {
      await pace();
      const it = client.iterator("/files/{}/comments", {
        pathArgs: [EICAR_SHA256],
        limit: 2,
      });
      const comments: VTObject[] = [];
      for await (const comment of it) {
        comments.push(comment);
      }
      expect(comments.length).toBeLessThanOrEqual(2);
      for (const c of comments) {
        expect(c.type).toBe("comment");
      }
    },
    TIMEOUT,
  );

  test(
    "getError surfaces a 404 as APIError",
    async () => {
      await pace();
      let caught: APIError | null = null;
      try {
        await client.getObject("/files/{}", {
          pathArgs: ["0000000000000000000000000000000000000000000000000000000000000000"],
        });
      } catch (e) {
        caught = e as APIError;
      }
      expect(caught).toBeInstanceOf(APIError);
      expect(caught!.code).toBe("NotFoundError");
    },
    TIMEOUT,
  );
});
