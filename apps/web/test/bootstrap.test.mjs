import assert from "node:assert/strict";
import { test } from "node:test";
import { surface } from "../src/index.ts";

test("the web surface stays unavailable until its foundation block", () => {
  assert.deepEqual(surface, { name: "web", available: false });
});
