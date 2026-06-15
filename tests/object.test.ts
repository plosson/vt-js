// Ported from vt-py tests/test_client.py (object-related cases).

import { describe, expect, test } from "bun:test";

import { VTObject } from "../src/index.ts";

describe("VTObject", () => {
  test("from dict", () => {
    const obj = VTObject.fromDict({
      type: "dummy_type",
      id: "dummy_id",
      attributes: { attr1: "foo", attr2: 1 },
      relationships: { foos: { data: [{ type: "foo", id: "foo_id" }] } },
    });

    expect(obj.id).toBe("dummy_id");
    expect(obj.type).toBe("dummy_type");
    expect(obj.attr1).toBe("foo");
    expect(obj.attr2).toBe(1);
    expect((obj.relationships.foos as any).data[0].id).toBe("foo_id");

    expect(() => VTObject.fromDict(1)).toThrow("Expecting dictionary, got: number");
    expect(() => VTObject.fromDict({})).toThrow("Object type not found");
    expect(() => VTObject.fromDict({ type: "dummy_type" })).toThrow(
      "Object id not found",
    );
    expect(() =>
      VTObject.fromDict({ type: "dummy_type", id: "dummy_id", attributes: 1 }),
    ).toThrow("Object attributes must be a dictionary");
  });

  test("date attributes are coerced to/from Date", () => {
    const obj = new VTObject("dummy_type");
    obj.foo_date = 0;
    expect(obj.foo_date).toEqual(new Date(0));

    // Assigning a Date stores the UNIX timestamp (seconds).
    obj.bar_date = new Date(0);
    expect(obj.get("bar_date")).toBe(0);
  });

  test("toDict round-trips nested attributes", () => {
    const obj = new VTObject("dummy");
    obj.whatever = { "1": "2" };
    expect(obj.toDict()).toEqual({
      type: "dummy",
      attributes: { whatever: { "1": "2" } },
    });
  });

  test("initial attributes are not marked modified", () => {
    const obj = VTObject.fromDict({
      type: "t",
      id: "i",
      attributes: { nested: { x: 1 }, other: 2 },
    });
    expect(obj.toDict(true).attributes).toEqual({});
  });

  test("nested mutation marks attribute modified", () => {
    const obj = VTObject.fromDict({
      type: "t",
      id: "i",
      attributes: { nested: { x: 1 }, other: 2 },
    });
    (obj.nested as any).x = 5;
    expect(obj.toDict(true)).toEqual({
      type: "t",
      id: "i",
      attributes: { nested: { x: 5 } },
    });
  });

  test("setting a new attribute marks it modified", () => {
    const obj = new VTObject("t", "i");
    obj.foo = "bar";
    expect(obj.toDict(true)).toEqual({
      type: "t",
      id: "i",
      attributes: { foo: "bar" },
    });
  });

  test("get returns default when absent", () => {
    const obj = new VTObject("t");
    expect(obj.get("missing")).toBeUndefined();
    expect(obj.get("missing", 42)).toBe(42);
  });

  test("context_attributes and relationships exposed", () => {
    const obj = VTObject.fromDict({
      type: "t",
      id: "i",
      attributes: {},
      context_attributes: { ctx: 1 },
      relationships: { rel: { data: [] } },
    });
    expect(obj.contextAttributes).toEqual({ ctx: 1 });
    expect(obj.relationships).toEqual({ rel: { data: [] } });
    expect(obj.error).toBeNull();
  });

  test("error field surfaced", () => {
    const obj = VTObject.fromDict({
      type: "t",
      id: "i",
      error: { code: "NotFoundError", message: "item not found." },
    });
    expect((obj.error as any).code).toBe("NotFoundError");
  });

  test("toString", () => {
    const obj = new VTObject("file", "abc");
    expect(String(obj)).toBe("file abc");
  });

  test("toDict tracks set, nested set and delete (test_object_to_dict)", () => {
    const obj = VTObject.fromDict({
      type: "dummy_type",
      id: "dummy_id",
      attributes: {
        attr1: "foo",
        attr2: 1,
        attr3: { subattr1: "bar" },
        attr4: { subattr1: "baz" },
      },
    });

    // Nested objects are plain in the output (no tracking proxy leaks).
    const full = obj.toDict();
    expect(full.attributes!.attr3).toEqual({ subattr1: "bar" });

    obj.setData("data_key", { some: "value" });

    // No changes yet: attributes empty, but the data field is present.
    let d = obj.toDict(true);
    expect(d.attributes).toEqual({});
    expect(d.data_key).toEqual({ some: "value" });

    // Setting attr1 to its previous value is not a change.
    obj.attr1 = "foo";
    d = obj.toDict(true);
    expect(d.attributes).toEqual({});

    // Changing attr1 marks it as the only modified attribute.
    obj.attr1 = "bar";
    d = obj.toDict(true);
    expect(Object.keys(d.attributes!)).toHaveLength(1);
    expect(d.attributes!.attr1).toBe("bar");

    // Mutating a nested attribute marks it too.
    (obj.attr3 as any).subattr1 = "foo";
    d = obj.toDict(true);
    expect(Object.keys(d.attributes!)).toHaveLength(2);
    expect(d.attributes!.attr1).toBe("bar");
    expect(d.attributes!.attr3).toEqual({ subattr1: "foo" });

    // Deleting a nested key marks the attribute as modified.
    delete (obj.attr4 as any).subattr1;
    d = obj.toDict(true);
    expect(Object.keys(d.attributes!)).toHaveLength(3);
    expect(d.attributes!.attr4).toEqual({});
  });
});
