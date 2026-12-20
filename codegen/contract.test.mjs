import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";
import test from "node:test";
import { generate } from "./contract.mjs";

const snapshot = await readFile(new URL("../openapi/platform.json", import.meta.url), "utf8");

test("the full contract generates byte-identical descriptors", () => {
  const first = generate(snapshot);
  assert.equal(first.count, 74);
  assert.equal(first.groups, 17);
  assert.equal(first.generated, generate(snapshot).generated);
  assert.equal(first.generated.match(/sensitive: true/g)?.length, 5);
  assert.equal(first.generated.match(/paged: true/g)?.length, 12);
});

test("nullable font flags keep the help for each role", () => {
  const { generated } = generate(snapshot);
  const { properties } = JSON.parse(snapshot).components.schemas.BrandingUpdate;
  for (const role of ["defaultFont", "displayFont"]) {
    const option = properties[role].oneOf.find((choice) => choice.type !== "null");
    const input = generated.split("\n").find((line) => line.includes(`wire: "${role}"`));
    assert.ok(option.description && input.includes(`help: ${JSON.stringify(option.description)}`));
  }
});

for (const [name, change] of Object.entries({
  "Forge omits an operation": (op) => {
    op["x-forge-skip"] = true;
  },
  "two commands have the same path": (op) => {
    op["x-forge-method-name"] = "create";
  },
  "a group masks the update command": (op) => {
    op["x-forge-group-name"] = "update";
  },
  "read/write classification is absent": (op) => {
    delete op["x-adorned-read-only"];
  },
  "the agent permission list is missing": (op) => {
    delete op["x-adorned-agent-access"];
  },
  "an unknown agent permission is present": (op) => {
    op["x-adorned-agent-access"] = ["admin"];
  },
  "a cursor has no continuation metadata": (op) => {
    delete op["x-adorned-pagination"];
  },
  "a parameter masks a built-in flag": (op) => {
    op.parameters[0].name = "platform";
  },
  "an unsupported response media type is introduced": (op) => {
    op.responses["200"].content = {
      "application/octet-stream": { schema: { type: "string", format: "binary" } },
    };
  },
})) {
  test("generation fails when " + name, () => {
    const doc = JSON.parse(snapshot);
    change(doc.paths["/v1/marketplaces"].get);
    assert.throws(() => generate(JSON.stringify(doc)));
  });
}
