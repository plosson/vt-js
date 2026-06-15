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

/** Defines a VT object and other helper classes. */

type Dict = Record<string, unknown>;

/**
 * Attributes whose name matches any of these patterns hold a date as a UNIX
 * timestamp. They are transparently converted to/from a `Date` on access,
 * mirroring vt-py's `Object.DATE_ATTRIBUTES` behaviour.
 */
const DATE_ATTRIBUTES: RegExp[] = [
  /.+_date$/,
  /^date$/,
  /^last_login$/,
  /^user_since$/,
];

function isDateAttribute(name: string): boolean {
  return DATE_ATTRIBUTES.some((re) => re.test(name));
}

function isPlainObject(value: unknown): value is Dict {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    !(value instanceof Date)
  );
}

/**
 * Recursively wraps a plain object in a Proxy that invokes `onChange` whenever
 * any nested property is assigned or deleted. This is the TypeScript equivalent
 * of vt-py's `WhistleBlowerDict`, used to track which attributes have been
 * modified so that `patch_object` only sends the changed fields.
 */
function wrapTracking(value: unknown, onChange: () => void): unknown {
  if (!isPlainObject(value)) {
    return value;
  }
  for (const key of Object.keys(value)) {
    value[key] = wrapTracking(value[key], onChange);
  }
  return new Proxy(value, {
    set(target, key, val) {
      if (typeof key === "string") {
        target[key] = wrapTracking(val, onChange);
        onChange();
        return true;
      }
      return Reflect.set(target, key, val);
    },
    deleteProperty(target, key) {
      const ok = Reflect.deleteProperty(target, key);
      onChange();
      return ok;
    },
  });
}

/** Recursively strips tracking proxies, returning plain objects. */
function toPlain(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value;
  }
  if (isPlainObject(value)) {
    const plain: Dict = {};
    for (const key of Object.keys(value)) {
      plain[key] = toPlain(value[key]);
    }
    return plain;
  }
  return value;
}

interface ObjectState {
  type: string;
  id: string | null;
  attributes: Dict;
  modifiedAttrs: Set<string>;
  modifiedData: Dict;
  contextAttributes: Dict;
  relationships: Dict;
  error: Dict | null;
}

/** Dictionary representation of a VirusTotal API object. */
export interface ObjectDict {
  type?: string;
  id?: string;
  attributes?: Dict;
  context_attributes?: Dict;
  relationships?: Dict;
  error?: Dict;
  [key: string]: unknown;
}

const STATE: unique symbol = Symbol("vt.object.state");
const SET_ATTR: unique symbol = Symbol("vt.object.setAttr");

/**
 * Encapsulates any type of object in the VirusTotal API.
 *
 * Instances are usually obtained from `Client.getObject`, but you can also
 * create them yourself to send new objects to the backend via
 * `Client.postObject`.
 *
 * Dynamic attributes behave like in vt-py: `obj.sha256` reads the `sha256`
 * attribute, `obj.foo = "bar"` sets it (and marks it as modified), and date
 * attributes are transparently exposed as `Date` objects.
 *
 * See https://docs.virustotal.com/reference/objects
 */
export class VTObject {
  // Index signature so dynamic attribute access type-checks. Access is routed
  // through the Proxy returned from the constructor.
  [key: string]: unknown;

  declare [STATE]: ObjectState;

  constructor(
    objType: string,
    objId: string | null = null,
    objAttributes: Dict | null = null,
    serverFields?: {
      contextAttributes?: Dict;
      relationships?: Dict;
      error?: Dict;
    },
  ) {
    if (objAttributes !== null && !isPlainObject(objAttributes)) {
      throw new Error("Object attributes must be a dictionary");
    }

    this[STATE] = {
      type: objType,
      id: objId,
      attributes: {},
      modifiedAttrs: new Set<string>(),
      modifiedData: {},
      contextAttributes: serverFields?.contextAttributes ?? {},
      relationships: serverFields?.relationships ?? {},
      error: serverFields?.error ?? null,
    };

    // Initial attributes are stored but NOT marked as modified, matching vt-py.
    if (objAttributes) {
      for (const [name, value] of Object.entries(objAttributes)) {
        this[SET_ATTR](name, value, false);
      }
    }

    return new Proxy(this, objectProxyHandler);
  }

  /**
   * Internal setter. Coerces dates, wraps objects for change tracking, and
   * optionally records the attribute as modified.
   */
  [SET_ATTR](name: string, value: unknown, markModified: boolean): void {
    const state = this[STATE];

    let stored: unknown = value;
    if (value instanceof Date) {
      stored = Math.floor(value.getTime() / 1000);
    }

    const isNew = !(name in state.attributes);
    const changed =
      isNew || JSON.stringify(state.attributes[name]) !== JSON.stringify(stored);

    stored = wrapTracking(stored, () => state.modifiedAttrs.add(name));
    state.attributes[name] = stored;

    if (markModified && changed) {
      state.modifiedAttrs.add(name);
    }
  }

  static fromDict(objDict: unknown): VTObject {
    if (!isPlainObject(objDict)) {
      const typeName =
        objDict === null ? "null" : Array.isArray(objDict) ? "array" : typeof objDict;
      throw new Error(`Expecting dictionary, got: ${typeName}`);
    }

    for (const field of ["type", "id"] as const) {
      if (!(field in objDict)) {
        throw new Error(`Object ${field} not found`);
      }
    }

    const dict = objDict as ObjectDict;
    return new VTObject(dict.type as string, dict.id as string, dict.attributes ?? null, {
      contextAttributes: dict.context_attributes,
      relationships: dict.relationships,
      error: dict.error,
    });
  }

  get id(): string | null {
    return this[STATE].id;
  }

  get type(): string {
    return this[STATE].type;
  }

  get contextAttributes(): Dict {
    return this[STATE].contextAttributes;
  }

  get relationships(): Dict {
    return this[STATE].relationships;
  }

  get error(): Dict | null {
    return this[STATE].error;
  }

  /** Sets a top-level field of the object's data (not an attribute). */
  setData(key: string, value: unknown): void {
    this[STATE].modifiedData[key] = value;
  }

  /**
   * Returns an attribute by name, or `defaultValue` if absent. The raw stored
   * value is returned (date attributes are NOT coerced), matching vt-py's
   * `Object.get`.
   */
  get(attrName: string, defaultValue: unknown = undefined): unknown {
    const state = this[STATE];
    return attrName in state.attributes ? state.attributes[attrName] : defaultValue;
  }

  toDict(modifiedAttributesOnly = false): ObjectDict {
    const state = this[STATE];
    const result: ObjectDict = { type: state.type, attributes: {} };

    if (state.id) {
      result.id = state.id;
    }

    const attributes: Dict = {};
    for (const [name, value] of Object.entries(state.attributes)) {
      if (!modifiedAttributesOnly || state.modifiedAttrs.has(name)) {
        attributes[name] = value;
      }
    }
    if (Object.keys(attributes).length > 0) {
      result.attributes = attributes;
    }

    if (Object.keys(state.relationships).length > 0) {
      result.relationships = state.relationships;
    }

    if (Object.keys(state.contextAttributes).length > 0) {
      result.context_attributes = state.contextAttributes;
    }

    for (const [key, val] of Object.entries(state.modifiedData)) {
      result[key] = val;
    }

    return toPlain(result) as ObjectDict;
  }

  toString(): string {
    return `${this[STATE].type} ${this[STATE].id}`;
  }
}

const objectProxyHandler: ProxyHandler<VTObject> = {
  get(target, key, receiver) {
    if (typeof key === "symbol") {
      const value = Reflect.get(target, key, target);
      return typeof value === "function" ? value.bind(target) : value;
    }
    // Real class members (methods, getters) take precedence over attributes.
    if (Reflect.has(target, key)) {
      const value = Reflect.get(target, key, target);
      return typeof value === "function" ? value.bind(target) : value;
    }
    // Dynamic VT attribute.
    const state = target[STATE];
    if (key in state.attributes) {
      const value = state.attributes[key];
      if (isDateAttribute(key) && typeof value === "number") {
        return new Date(value * 1000);
      }
      return value;
    }
    return undefined;
  },

  set(target, key, value) {
    if (typeof key === "symbol") {
      return Reflect.set(target, key, value, target);
    }
    target[SET_ATTR](key, value, true);
    return true;
  },

  has(target, key) {
    if (typeof key === "string" && key in target[STATE].attributes) {
      return true;
    }
    return Reflect.has(target, key);
  },

  ownKeys(target) {
    return Reflect.ownKeys(target).concat(Object.keys(target[STATE].attributes));
  },

  getOwnPropertyDescriptor(target, key) {
    if (typeof key === "string" && key in target[STATE].attributes) {
      return {
        configurable: true,
        enumerable: true,
        value: target[STATE].attributes[key],
        writable: true,
      };
    }
    return Reflect.getOwnPropertyDescriptor(target, key);
  },
};
