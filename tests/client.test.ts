// Ported from vt-py tests/test_client.py (client/HTTP cases).

import { afterEach, describe, expect, test } from "bun:test";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { APIError, Client, urlId, VTObject } from "../src/index.ts";
import { jsonResponse, MockServer } from "./helpers.ts";

let server: MockServer;
afterEach(() => server?.stop());

function tmpFile(name: string): string {
  return join(tmpdir(), `ke-vt-${Date.now()}-${name}`);
}

describe("Client construction", () => {
  test("rejects invalid API keys", () => {
    // @ts-expect-error testing runtime validation
    expect(() => new Client(123)).toThrow("API key must be a string");
    expect(() => new Client("")).toThrow("API key can not be an empty string");
  });
});

describe("urlId", () => {
  test("matches base64url without padding", () => {
    // Equivalent to vt-py's url_id (base64.urlsafe_b64encode, stripped '=').
    expect(urlId("https://www.virustotal.com")).toBe(
      "aHR0cHM6Ly93d3cudmlydXN0b3RhbC5jb20",
    );
  });
});

describe("Client HTTP", () => {
  test("get", async () => {
    server = new MockServer();
    server.expectOrdered("/api/v3/foo", jsonResponse({ data: "dummy_data" }));
    server.start();
    const client = server.newClient();
    const response = await client.get("/foo");
    expect(response.status).toBe(200);
    expect(server.received[0]!.headers.get("x-apikey")).toBe("dummy_api_key");
  });

  test("getData", async () => {
    server = new MockServer();
    server.expectOrdered("/api/v3/foo", jsonResponse({ data: "dummy_data" }));
    server.start();
    const client = server.newClient();
    expect(await client.getData("/foo")).toBe("dummy_data");
  });

  test("getObject", async () => {
    server = new MockServer();
    server.expectOrdered(
      "/api/v3/dummy_types/dummy_id",
      jsonResponse({
        data: {
          id: "dummy_id",
          type: "dummy_type",
          attributes: { foo: "foo", bar: "bar" },
        },
      }),
    );
    server.start();
    const client = server.newClient();
    const obj = await client.getObject("/dummy_types/dummy_id");
    expect(obj.id).toBe("dummy_id");
    expect(obj.type).toBe("dummy_type");
    expect(obj.foo).toBe("foo");
    expect(obj.get("baz")).toBeUndefined();
  });

  test("postObject sends full object", async () => {
    server = new MockServer();
    server.expectOrdered(
      "/api/v3/dummy_types",
      jsonResponse({
        data: { id: "dummy_id", type: "dummy_type", attributes: { foo: "foo" } },
      }),
      "POST",
    );
    server.start();
    const client = server.newClient();

    const obj = new VTObject("dummy_type");
    obj.foo = "foo";
    const result = await client.postObject("/dummy_types", obj);

    expect(result.id).toBe("dummy_id");
    expect(JSON.parse(server.received[0]!.body)).toEqual({
      data: { type: "dummy_type", attributes: { foo: "foo" } },
    });
    expect(server.received[0]!.headers.get("content-type")).toBe("application/json");
  });

  test("patchObject sends only modified attributes", async () => {
    server = new MockServer();
    server.expectOrdered(
      "/api/v3/dummy_types/dummy_id",
      jsonResponse({
        data: {
          id: "dummy_id",
          type: "dummy_type",
          attributes: { foo: 2 },
          context_attributes: { a: "b" },
        },
      }),
      "PATCH",
    );
    server.start();
    const client = server.newClient();

    const obj = new VTObject("dummy_type", "dummy_id", { foo: 1, bar: 2 });
    obj.foo = 2;
    await client.patchObject("/dummy_types/dummy_id", obj);

    expect(JSON.parse(server.received[0]!.body)).toEqual({
      data: { type: "dummy_type", id: "dummy_id", attributes: { foo: 2 } },
    });
  });

  test("delete with json body", async () => {
    server = new MockServer();
    server.expectOrdered("/api/v3/foo", jsonResponse({ data: "dummy_data" }), "DELETE");
    server.start();
    const client = server.newClient();
    const response = await client.delete("/foo", { jsonData: { hello: "world" } });
    expect(response.status).toBe(200);
    expect(JSON.parse(server.received[0]!.body)).toEqual({ hello: "world" });
  });

  test("iterator over a single-item collection", async () => {
    server = new MockServer();
    server.expectOrdered(
      "/api/v3/dummy_collection/foo",
      jsonResponse({
        data: [{ id: "dummy_id_1", type: "dummy_type", attributes: { order: 0 } }],
      }),
    );
    server.start();
    const client = server.newClient();
    const seen: string[] = [];
    for await (const obj of client.iterator("/dummy_collection/foo", { limit: 10 })) {
      seen.push(obj.id!);
    }
    expect(seen).toEqual(["dummy_id_1"]);
  });
});

describe("Client file helpers", () => {
  const HASH = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

  test("getFile hits /files/{hash}", async () => {
    server = new MockServer();
    server.expectOrdered(
      `/api/v3/files/${HASH}`,
      jsonResponse({
        data: { id: HASH, type: "file", attributes: { size: 68 } },
      }),
    );
    server.start();
    const client = server.newClient();
    const f = await client.getFile(HASH);
    expect(f.type).toBe("file");
    expect(f.id).toBe(HASH);
    expect(f.size).toBe(68);
  });

  test("fileRelationship iterates /files/{hash}/{relationship}", async () => {
    server = new MockServer();
    server.expectOrdered(
      `/api/v3/files/${HASH}/contacted_domains`,
      jsonResponse({
        data: [{ id: "evil.example", type: "domain", attributes: {} }],
      }),
    );
    server.start();
    const client = server.newClient();
    const ids: string[] = [];
    for await (const d of client.fileRelationship(HASH, "contacted_domains", { limit: 5 })) {
      ids.push(d.id!);
    }
    expect(ids).toEqual(["evil.example"]);
  });

  test("fileBehaviours iterates /files/{hash}/behaviours", async () => {
    server = new MockServer();
    server.expectOrdered(
      `/api/v3/files/${HASH}/behaviours`,
      jsonResponse({
        data: [
          { id: `${HASH}_sandbox`, type: "file_behaviour", attributes: {} },
        ],
      }),
    );
    server.start();
    const client = server.newClient();
    const reports = [];
    for await (const r of client.fileBehaviours(HASH)) {
      reports.push(r);
    }
    expect(reports).toHaveLength(1);
    expect(reports[0]!.type).toBe("file_behaviour");
  });

  test("fileBehaviourSummary returns the data field", async () => {
    server = new MockServer();
    server.expectOrdered(
      `/api/v3/files/${HASH}/behaviour_summary`,
      jsonResponse({ data: { processes_created: ["a.exe"], mutexes_created: [] } }),
    );
    server.start();
    const client = server.newClient();
    const summary = (await client.fileBehaviourSummary(HASH)) as {
      processes_created: string[];
    };
    expect(summary.processes_created).toEqual(["a.exe"]);
  });
});

describe("Client downloads", () => {
  test("downloadFile writes content", async () => {
    server = new MockServer();
    server.expectOrdered("/api/v3/files/abc/download", {
      body: "filecontent",
      contentType: "text/plain",
    });
    server.start();
    const client = server.newClient();

    const dest = tmpFile("download");
    await client.downloadFile("abc", dest);
    expect(await Bun.file(dest).text()).toBe("filecontent");
  });

  test("downloadFile surfaces API errors", async () => {
    server = new MockServer();
    server.expectOrdered(
      "/api/v3/files/dead/download",
      jsonResponse(
        { error: { code: "NotFoundError", message: "Resource not found." } },
        404,
      ),
    );
    server.start();
    const client = server.newClient();

    let caught: APIError | null = null;
    try {
      await client.downloadFile("dead", tmpFile("err"));
    } catch (e) {
      caught = e as APIError;
    }
    expect(caught).toBeInstanceOf(APIError);
    expect(caught!.code).toBe("NotFoundError");
    expect(caught!.message).toBe("Resource not found.");
  });

  test("downloadZipFiles polls until finished", async () => {
    server = new MockServer();
    server.expectOrdered(
      "/api/v3/intelligence/zip_files",
      jsonResponse({
        data: { id: "1234", type: "zip_file", attributes: { status: "starting" } },
      }),
      "POST",
    );
    server.expectOrdered(
      "/api/v3/intelligence/zip_files/1234",
      jsonResponse({
        data: { id: "1234", type: "zip_file", attributes: { status: "creating" } },
      }),
    );
    server.expectOrdered(
      "/api/v3/intelligence/zip_files/1234",
      jsonResponse({
        data: { id: "1234", type: "zip_file", attributes: { status: "finished" } },
      }),
    );
    server.expectOrdered("/api/v3/intelligence/zip_files/1234/download", {
      body: "filecontent",
      contentType: "text/plain",
    });
    server.start();
    const client = server.newClient();

    const dest = tmpFile("zip");
    await client.downloadZipFiles(["h1", "h2"], dest, { password: "pass", sleepTime: 0 });
    expect(await Bun.file(dest).text()).toBe("filecontent");
    expect(JSON.parse(server.received[0]!.body)).toEqual({
      data: { hashes: ["h1", "h2"], password: "pass" },
    });
  });

  test("downloadZipFiles raises on creation failure", async () => {
    server = new MockServer();
    server.expectOrdered(
      "/api/v3/intelligence/zip_files",
      jsonResponse({
        data: { id: "1234", type: "zip_file", attributes: { status: "starting" } },
      }),
      "POST",
    );
    server.expectOrdered(
      "/api/v3/intelligence/zip_files/1234",
      jsonResponse({
        data: { id: "1234", type: "zip_file", attributes: { status: "timeout" } },
      }),
    );
    server.start();
    const client = server.newClient();

    let caught: APIError | null = null;
    try {
      await client.downloadZipFiles(["h1", "h2"], tmpFile("ziperr"), {
        password: "pass",
        sleepTime: 0,
      });
    } catch (e) {
      caught = e as APIError;
    }
    expect(caught!.code).toBe("ServerError");
    expect(caught!.message).toBe("Error when creating zip file: timeout");
  });
});

describe("Client scanning", () => {
  test("scanFile uploads via upload_url", async () => {
    server = new MockServer();
    server.start();
    const uploadUrl = `${server.host}/upload`;
    server.expectOrdered("/api/v3/files/upload_url", jsonResponse({ data: uploadUrl }));
    server.expectOrdered(
      "/upload",
      jsonResponse({
        data: { id: "dummy_id", type: "analysis", attributes: { foo: "foo" } },
      }),
      "POST",
    );

    const client = server.newClient();
    const analysis = await client.scanFile(new Blob(["dummy file"]));
    expect(analysis.type).toBe("analysis");
  });

  test.each([false, true])("scanUrl (private=%p)", async (priv) => {
    server = new MockServer();
    const path = `/api/v3/${priv ? "private/" : ""}urls`;
    const type = `${priv ? "private_" : ""}analysis`;
    server.expectOrdered(
      path,
      jsonResponse({ data: { id: "dummy_id", type, attributes: { foo: "foo" } } }),
      "POST",
    );
    server.start();
    const client = server.newClient();

    const analysis = priv
      ? await client.scanUrlPrivate("https://www.dummy.url")
      : await client.scanUrl("https://www.dummy.url");
    expect(analysis.type).toBe(type);
  });

  test("scanFilePrivate waits for completion", async () => {
    server = new MockServer();
    server.start();
    const uploadUrl = `${server.host}/upload`;
    server.expectOrdered(
      "/api/v3/private/files/upload_url",
      jsonResponse({ data: uploadUrl }),
    );
    server.expectOrdered(
      "/upload",
      jsonResponse({
        data: {
          id: "dummy_scan_id",
          type: "private_analysis",
          attributes: { status: "queued" },
        },
      }),
      "POST",
    );
    server.expectOrdered(
      "/api/v3/private/analyses/dummy_scan_id",
      jsonResponse({
        data: {
          id: "dummy_scan_id",
          type: "private_analysis",
          attributes: { status: "completed" },
        },
      }),
    );

    const client = server.newClient();
    const analysis = await client.scanFilePrivate(new Blob(["test"]), {
      waitForCompletion: true,
    });
    expect(analysis.id).toBe("dummy_scan_id");
    expect(analysis.status).toBe("completed");
  });

  test("custom user headers are sent", async () => {
    server = new MockServer();
    server.expectOrdered("/api/v3/foo", jsonResponse({ data: "x" }));
    server.start();
    const client = new Client("dummy_api_key", {
      host: server.host,
      headers: { foo: "bar" },
    });
    await client.get("/foo");
    const headers = server.received[0]!.headers;
    expect(headers.get("x-apikey")).toBe("dummy_api_key");
    expect(headers.get("user-agent")).toContain("gzip");
    expect(headers.get("foo")).toBe("bar");
  });
});
