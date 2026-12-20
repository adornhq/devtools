import { parse } from "@cloudflare/forge";
import assert from "node:assert/strict";

export function generate(text) {
  const document = JSON.parse(text);
  const forge = parse(text);
  assert.equal(forge.baseUrl, "https://api.adornhq.com");
  assert.equal(document.info.title, "Adorn Platform API");
  const schemas = document.components.schemas;
  function resolve(schema) {
    if (!schema.$ref) return schema;
    const name = schema.$ref.replace(/^#\/components\/schemas\//, "");
    assert(Object.hasOwn(schemas, name), "Unsupported reference " + schema.$ref);
    return schemas[name];
  }

  function sensitive(schema, seen = new Set()) {
    if (schema["x-forge-sensitive"]) return true;
    const value = resolve(schema);
    if (seen.has(value)) return false;
    seen.add(value);
    return (
      value["x-forge-sensitive"] ||
      Object.values(value).some(
        (child) => child && typeof child === "object" && sensitive(child, seen),
      )
    );
  }

  const quote = JSON.stringify;
  const kebab = (name) => name.replace(/([a-z0-9])([A-Z])/g, "$1-$2").toLowerCase();
  const reserved = new Set([
    "auth",
    "switch",
    "whoami",
    "update",
    "commands",
    "search",
    "schema",
    "completions",
    "help",
  ]);
  const operationIds = new Set(),
    commands = new Set();
  const unmapped = new Set(
    Object.entries(document.paths).flatMap(([path, item]) =>
      Object.keys(item).map((verb) => verb.toUpperCase() + " " + path),
    ),
  );

  function describe(method) {
    const { path, httpMethod: verb } = method;
    const route = verb + " " + path;
    assert(unmapped.delete(route), "Duplicate or unknown route " + route);
    assert(
      ["GET", "POST", "PUT", "PATCH", "DELETE"].includes(verb) && path.startsWith("/v1/"),
      route,
    );
    const op = document.paths[path][verb.toLowerCase()];
    const group = method.group.name.kebab(),
      name = method.name.kebab();
    assert.equal(group, op["x-forge-group-name"], route);
    assert.equal(name, op["x-forge-method-name"], route);
    assert.equal(method.group.path.length, 1);
    assert(!reserved.has(group) && name !== "help" && group && name, route);
    const command = group + " " + name;
    assert(!commands.has(command), "Duplicate command " + command);
    commands.add(command);
    assert(
      op.operationId && !operationIds.has(op.operationId),
      "Missing or duplicate operation ID " + route,
    );
    operationIds.add(op.operationId);
    const readOnly = method.extension("x-adorned-read-only");
    assert.equal(typeof readOnly, "boolean", route);
    const agentAccess = method.extension("x-adorned-agent-access");
    assert(
      Array.isArray(agentAccess) &&
        agentAccess.every((access) => access === "read" || access === "manage") &&
        new Set(agentAccess).size === agentAccess.length &&
        (!agentAccess.includes("read") || (readOnly && agentAccess.includes("manage"))),
      "Invalid agent permissions " + route,
    );
    assert.deepEqual(op.security, [{ apiKey: [] }, { oauth: ["platform.admin"] }], route);
    const page = method.extension("x-adorned-pagination");
    const params = op.parameters ?? [];
    assert.equal(
      !!page,
      params.some((p) => p.name === "cursor"),
      "Missing cursor metadata " + route,
    );
    if (page) assert.deepEqual(page, { parameter: "cursor", next: "nextCursor" });
    // "body" is also reserved by the client's request validation schema.
    const flags = new Set([
      "help",
      "all",
      "body",
      "dry-run",
      "output-file",
      "api-key-stdin",
      "platform",
      "max-pages",
    ]);
    const inputs = [];
    let hasPositional = false;
    function input(wire, location, schema, required, help) {
      const flag = kebab(wire);
      assert(
        /^[a-z][a-z0-9-]*$/.test(flag) && !flags.has(flag),
        "Invalid or duplicate flag " + flag + " on " + route,
      );
      flags.add(flag);
      const shape = resolve(schema);
      // Nullable properties can describe the non-null alternative beside its reference.
      const choices = (shape.oneOf ?? [shape]).filter((s) => resolve(s).type !== "null");
      const choice = choices.length === 1 ? choices[0] : {};
      const base = resolve(choice);
      const type = Array.isArray(base.type) ? base.type.find((t) => t !== "null") : base.type;
      const kind =
        { string: "String", boolean: "Boolean", integer: "Integer", number: "Number" }[type] ??
        "Json";
      assert(kind !== "Json" || location === "Body", "Unsupported parameter " + wire);
      const values = base.enum ?? [];
      assert(values.every((v) => typeof v === "string"));
      const positional =
        location === "Path" &&
        (path.endsWith("{" + wire + "}") ||
          (group === "marketplaces" && wire === "marketplaceUid"));
      if (positional) {
        assert(!hasPositional, "Ambiguous positional arguments " + route);
        hasPositional = true;
      }
      inputs.push(
        `        Input { wire: ${quote(wire)}, flag: ${quote(flag)}, location: Location::${location}, kind: Kind::${kind}, required: ${!!required}, positional: ${positional}, values: &${quote(values)}, help: ${quote(help || shape.description || choice.description || "")} },`,
      );
    }
    const variables = new Set(Array.from(path.matchAll(/\{([^}]+)\}/g), (m) => m[1]));
    for (const p of params) {
      const location = { query: "Query", path: "Path", header: "Header" }[p.in];
      assert(location && (!p.style || ["simple", "form"].includes(p.style)), route);
      if (p.in === "path") assert(p.required && variables.delete(p.name), route);
      if (p.in === "header") assert(p.name === "Idempotency-Key", route);
      input(p.name, location, p.schema, p.required, p.description);
    }
    assert.equal(variables.size, 0, route);
    const body = op.requestBody;
    if (body) {
      assert(
        body.required && method.body?.json && Object.keys(body.content).length === 1,
        "Unsupported body " + route,
      );
      const root = resolve(body.content["application/json"].schema);
      assert(root.properties || root.oneOf, route);
      for (const [key, schema] of Object.entries(root.properties ?? {})) {
        input(key, "Body", schema, root.required?.includes(key), schema.description);
      }
    }
    const successes = Object.entries(op.responses).filter(([status]) => status.startsWith("2"));
    assert(successes.length, route);
    for (const [code] of successes) assert(/^2[0-9]{2}$/.test(code), "Unsupported status " + code);
    for (const [, other] of successes.slice(1))
      assert.deepEqual(other.content, successes[0][1].content, route);
    const [[status, response]] = successes;
    const content = response.content ?? {};
    const json = content["application/json"]?.schema;
    const format =
      status === "204" ? "Empty" : json ? "Json" : content["font/woff2"] ? "Font" : "Image";
    if (format === "Empty") assert.equal(Object.keys(content).length, 0, route);
    if (format === "Font") assert.deepEqual(Object.keys(content), ["font/woff2"], route);
    if (format === "Image")
      assert.deepEqual(Object.keys(content).sort(), ["image/jpeg", "image/png"], route);
    if (format === "Json") assert.equal(Object.keys(content).length, 1, route);
    if (page) assert(resolve(json).properties?.nextCursor, route);
    return `    Operation {
        group: ${quote(group)}, name: ${quote(name)}, id: ${quote(op.operationId)},
        method: ${quote(verb)}, path: ${quote(path)},
        summary: ${quote(method.summary)}, description: ${quote(method.description)},
        read_only: ${readOnly}, paged: ${!!page}, body: ${!!body}, sensitive: ${!!json && sensitive(json)},
        agent_access: &${quote(agentAccess)},
        statuses: &${quote(successes.map(([status]) => Number(status)))}, response: Format::${format},
        inputs: &[
${inputs.join("\n")}
        ],
    },`;
  }
  const operations = forge.groups.flatMap((group) => group.methods.map(describe));
  assert(
    operations.length && unmapped.size === 0,
    "Forge omitted routes: " + [...unmapped].join(", "),
  );
  const generated = `// Generated by npm run generate. Edit the public OpenAPI contract instead.
use super::{Format, Input, Kind, Location, Operation};

#[rustfmt::skip]
pub static OPERATIONS: &[Operation] = &[
${operations.join("\n")}
];
`;
  return {
    generated,
    count: operations.length,
    groups: new Set([...commands].map((c) => c.split(" ")[0])).size,
  };
}
