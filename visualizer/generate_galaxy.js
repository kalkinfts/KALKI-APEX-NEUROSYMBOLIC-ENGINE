#!/usr/bin/env node
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

function escapeXml(value) {
  return String(value).replace(/[<>&"']/g, char => ({
    "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;", "'": "&apos;"
  })[char]);
}

function renderGalaxy(branches) {
  const width = 1280, height = 760, cx = 390, cy = 380;
  const unique = new Map();
  for (const item of branches) {
    if (item && item.name && item.hash) unique.set(item.name, item);
  }
  const visible = [...unique.values()]
    .sort((a, b) => a.name.localeCompare(b.name)).slice(0, 18);
  const colors = visible.map((_, index) =>
    index === 0 ? "#FFD700" : index % 2 === 0 ? "#00D8FF" : "#C084FC");
  const rings = [...new Set(visible.map((_, index) => Math.floor(index / 6)))];
  const ringMarkup = rings.map(ring => {
    const radius = 82 + ring * 85;
    return '<circle class="topology-ring" cx="' + cx + '" cy="' + cy +
      '" r="' + radius + '" fill="none" stroke="#64748B" stroke-opacity=".28" stroke-dasharray="3 8"/>';
  }).join("\n");
  const nodes = visible.map((branch, index) => {
    const ring = Math.floor(index / 6), slot = index % 6;
    const count = Math.min(6, visible.length - ring * 6);
    const angle = 2 * Math.PI * slot / Math.max(count, 1) - Math.PI / 2 + ring * 0.23;
    const radius = 82 + ring * 85;
    const x = cx + Math.cos(angle) * radius, y = cy + Math.sin(angle) * radius;
    const color = colors[index];
    const label = escapeXml(branch.name.replace(/^origin\//, ""));
    const hash = escapeXml(branch.hash.slice(0, 10));
    return [
      '<g class="branch-node">',
      '<line x1="' + cx + '" y1="' + cy + '" x2="' + x.toFixed(2) +
        '" y2="' + y.toFixed(2) + '" stroke="' + color + '" stroke-opacity=".34"/>',
      '<circle cx="' + x.toFixed(2) + '" cy="' + y.toFixed(2) +
        '" r="7" fill="' + color + '"><title>' + label + ' (' + hash + ')</title></circle>',
      '</g>'
    ].join("");
  }).join("\n");
  const legend = visible.map((branch, index) => {
    const y = 132 + index * 29;
    const color = colors[index];
    const fullName = branch.name.replace(/^origin\//, "");
    const label = escapeXml(fullName.length > 54 ? fullName.slice(0, 51) + "..." : fullName);
    const hash = escapeXml(branch.hash.slice(0, 10));
    const title = escapeXml(fullName + " (" + branch.hash + ")");
    return [
      '<g class="branch-legend-item">',
      '<title>' + title + '</title>',
      '<circle cx="758" cy="' + (y - 4) + '" r="5" fill="' + color + '"/>',
      '<text x="774" y="' + y + '" fill="#E2E8F0" font-family="monospace" font-size="11">' +
        label + ' · ' + hash + '</text>',
      '</g>'
    ].join("");
  }).join("\n");
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + width + ' ' + height +
      '" role="img" aria-labelledby="title desc">',
    '<title id="title">Aether-Forge branch topology snapshot</title>',
    '<desc id="desc">' + visible.length +
      ' Git refs shown in a bounded topology and non-overlapping legend. Static telemetry, not merge or verification status.</desc>',
    '<defs><radialGradient id="glow"><stop offset="0" stop-color="#FFD700" stop-opacity=".9"/>' +
      '<stop offset="1" stop-color="#090D16" stop-opacity="0"/></radialGradient></defs>',
    '<rect width="' + width + '" height="' + height + '" rx="18" fill="#090D16"/>',
    '<text x="36" y="48" fill="#E2E8F0" font-family="monospace" font-size="16">AETHER-FORGE / GIT REF TOPOLOGY</text>',
    '<text x="36" y="72" fill="#94A3B8" font-family="monospace" font-size="11">STATIC SNAPSHOT · ' +
      visible.length + ' REFS · HASHES TRUNCATED FOR DISPLAY</text>',
    '<circle cx="' + cx + '" cy="' + cy + '" r="72" fill="url(#glow)"/>',
    ringMarkup,
    nodes,
    '<circle cx="' + cx + '" cy="' + cy + '" r="13" fill="#FFD700"/>',
    '<text x="' + cx + '" y="' + (cy + 34) +
      '" text-anchor="middle" fill="#FFD700" font-family="monospace" font-size="12">GIT REF CORE</text>',
    '<line x1="720" y1="96" x2="720" y2="670" stroke="#334155"/>',
    '<text x="750" y="96" fill="#FFD700" font-family="monospace" font-size="12">BRANCH INDEX</text>',
    legend,
    '<text x="36" y="' + (height - 22) +
      '" fill="#94A3B8" font-family="monospace" font-size="10">STATIC REF SNAPSHOT · NOT CI HEALTH OR MERGE VERIFICATION</text>',
    '</svg>', ''
  ].join("\n");
}

function readGitBranches() {
  const output = execFileSync("git", [
    "for-each-ref", "--format=%(refname:short)|%(objectname:short)",
    "refs/heads", "refs/remotes/origin"
  ], { encoding: "utf8" });
  return output.split(/\r?\n/).filter(Boolean).map(line => {
    const [name, hash] = line.split("|");
    return { name: name.replace(/^origin\//, ""), hash };
  });
}

if (require.main === module) {
  const output = path.join(process.cwd(), "assets", "galaxy-topology.svg");
  fs.mkdirSync(path.dirname(output), { recursive: true });
  const refs = readGitBranches();
  fs.writeFileSync(output, renderGalaxy(refs), "utf8");
  process.stdout.write("Generated " + output + " from " + refs.length + " Git refs.\n");
}
module.exports = { escapeXml, renderGalaxy };
