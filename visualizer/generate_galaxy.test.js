"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { renderGalaxy } = require("./generate_galaxy");

test("uses the correct SVG namespace and labels the snapshot", () => {
  const svg = renderGalaxy([{ name: "main", hash: "abcdef123456" }]);
  assert.match(svg, /xmlns="http:\/\/www\.w3\.org\/2000\/svg"/);
  assert.match(svg, /STATIC REF SNAPSHOT/);
  assert.match(svg, /main/);
});

test("escapes untrusted branch names", () => {
  const svg = renderGalaxy([{ name: '<script>alert("x")</script>', hash: "1234567890" }]);
  assert.doesNotMatch(svg, /<script>/);
  assert.match(svg, /&lt;script&gt;/);
});

test("deduplicates refs and produces stable output", () => {
  const a = { name: "main", hash: "aaaabbbbcccc" };
  const b = { name: "feature", hash: "111122223333" };
  assert.equal(renderGalaxy([a, b]), renderGalaxy([b, a]));
  assert.equal((renderGalaxy([a, a]).match(/class="branch-node"/g) || []).length, 1);
});

test("keeps all eighteen branch labels inside a separate readable legend", () => {
  const branches = Array.from({ length: 18 }, (_, index) => ({
    name: "feature/branch-" + String(index).padStart(2, "0"),
    hash: String(index).padStart(40, "a")
  }));
  const svg = renderGalaxy(branches);
  assert.match(svg, /viewBox="0 0 1280 760"/);
  assert.equal((svg.match(/class="branch-node"/g) || []).length, 18);
  assert.equal((svg.match(/class="branch-legend-item"/g) || []).length, 18);
  assert.match(svg, /feature\/branch-17/);
  assert.match(svg, /non-overlapping legend/);
});
