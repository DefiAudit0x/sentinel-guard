"use strict";

// Application-local compatibility patch for query-string 7.1.3's CommonJS caller
// and decode-uri-component 0.5.1's default ESM export. This does not change the
// decoder implementation. Keep the exact upstream and patched hashes reviewed.
// npm ci runs this through postinstall. With --ignore-scripts, run it explicitly.
// --check verifies the installed patch without editing any file.
const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const { createRequire } = require("node:module");
const path = require("node:path");

const ORIGINAL_SHA256 = "caa3f2c8b45dfe1e91db22ae10743af68de8d96f26515132bb52485ec0f037fa";
const PATCHED_SHA256 = "fc1ca6e1961ba005e554b1bc0de932d6454bf59bfaea03d02c7261dbdcafcdbd";
const DECODER_SHA256 = "6a86ac891edf15c5efa0841ebb31935e3669d58b98318b57d7b08a4530317cb0";
const ORIGINAL_LINE = "const decodeComponent = require('decode-uri-component');";
const PATCHED_LINE = "const decodeComponent = require('decode-uri-component').default;";
const sha256 = (value) => createHash("sha256").update(value).digest("hex");

function applyDecoderCompatibility({ checkOnly = false } = {}) {
  const projectRoot = path.resolve(__dirname, "..");
  const moduleRoot = path.join(projectRoot, "node_modules");
  const projectRequire = createRequire(path.join(projectRoot, "package.json"));
  const sdkPackagePath = projectRequire.resolve("@meteorwallet/sdk/package.json");
  const sdkRequire = createRequire(sdkPackagePath);
  const queryPath = sdkRequire.resolve("query-string");
  const queryRequire = createRequire(queryPath);
  const decoderPath = queryRequire.resolve("decode-uri-component");

  for (const file of [sdkPackagePath, queryPath, decoderPath]) {
    const relative = path.relative(moduleRoot, fs.realpathSync(file));
    assert.ok(relative && !relative.startsWith(`..${path.sep}`) && relative !== ".."
      && !path.isAbsolute(relative), `Dependency is outside this checkout: ${file}`);
    assert.ok(fs.lstatSync(file).isFile(), `Dependency must be a regular file: ${file}`);
  }
  const sdk = JSON.parse(fs.readFileSync(sdkPackagePath, "utf8"));
  const query = JSON.parse(fs.readFileSync(path.join(path.dirname(queryPath), "package.json"), "utf8"));
  const decoder = JSON.parse(fs.readFileSync(path.join(path.dirname(decoderPath), "package.json"), "utf8"));
  assert.equal(sdk.version, "3.24.1", "Review the parent patch before changing the SDK");
  assert.equal(query.version, "7.1.3", "Review the parent patch before changing query-string");
  assert.equal(decoder.version, "0.5.1", "Review the parent patch before changing the decoder");
  assert.equal(decoder.type, "module");
  assert.equal(sha256(fs.readFileSync(decoderPath)), DECODER_SHA256, "Unexpected decoder source");
  assert.equal(typeof queryRequire("decode-uri-component").default, "function",
    "This Node runtime must support synchronous require of the decoder's default ESM export");

  const source = fs.readFileSync(queryPath, "utf8");
  const before = sha256(source);
  let changed = false;
  if (before === ORIGINAL_SHA256) {
    assert.equal(checkOnly, false, "Decoder parent compatibility patch is missing; run postinstall");
    assert.equal(source.split(ORIGINAL_LINE).length, 2);
    const patched = source.replace(ORIGINAL_LINE, PATCHED_LINE);
    assert.equal(sha256(patched), PATCHED_SHA256);
    fs.writeFileSync(queryPath, patched);
    changed = true;
  } else {
    assert.equal(before, PATCHED_SHA256, "Unexpected parent source; refusing to alter it");
  }
  const installedHash = sha256(fs.readFileSync(queryPath));
  assert.equal(installedHash, PATCHED_SHA256);
  return {
    sdk: sdk.version, parent: query.version, decoder: decoder.version, changed,
    parentPath: path.relative(projectRoot, queryPath),
    originalParentSha256: ORIGINAL_SHA256, patchedParentSha256: installedHash,
    decoderSha256: DECODER_SHA256,
  };
}

module.exports = { applyDecoderCompatibility };

if (require.main === module) {
  assert.ok(process.argv.length === 2
    || (process.argv.length === 3 && process.argv[2] === "--check"), "Usage: script [--check]");
  console.log(JSON.stringify(applyDecoderCompatibility({ checkOnly: process.argv[2] === "--check" }), null, 2));
}
