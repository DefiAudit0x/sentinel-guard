import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { rolldown } from "rolldown";

const root = fileURLToPath(new URL("../", import.meta.url));
const require = createRequire(import.meta.url);
const sdkRequire = createRequire(require.resolve("@meteorwallet/sdk/package.json"));
const nanoidPath = sdkRequire.resolve("nanoid");
const browserNanoidPath = path.join(path.dirname(nanoidPath), "index.browser.js");
const queryPath = sdkRequire.resolve("query-string");
const queryRequire = createRequire(queryPath);
const decoderPath = queryRequire.resolve("decode-uri-component");
const sha256 = (value) => createHash("sha256").update(value).digest("hex");

function isolatedProbe(source, { timeout = 10_000 } = {}) {
  const result = spawnSync(process.execPath, ["--input-type=module", "-e", source], {
    cwd: root, encoding: "utf8", timeout, killSignal: "SIGKILL", maxBuffer: 1024 * 1024,
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null, result.stderr);
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
  return result.stdout.trim() ? JSON.parse(result.stdout) : null;
}

test("the SDK resolves the reviewed patched dependencies without changing the Nano ID 3.x build consumer", () => {
  const packageFor = (entry) => JSON.parse(fs.readFileSync(path.join(path.dirname(entry), "package.json"), "utf8"));
  assert.equal(packageFor(nanoidPath).version, "5.1.16");
  assert.equal(packageFor(queryPath).version, "7.1.3");
  assert.equal(packageFor(decoderPath).version, "0.5.1");
  const postcssRequire = createRequire(require.resolve("postcss"));
  assert.equal(JSON.parse(fs.readFileSync(postcssRequire.resolve("nanoid/package.json"), "utf8")).version, "3.3.20");
});

test("the guarded parent patch is installed and its check is repeatable without changing bytes", () => {
  const script = path.join(root, "scripts/apply-query-string-decoder-compat.cjs");
  const before = fs.readFileSync(queryPath);
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const child = spawnSync(process.execPath, [script, "--check"], {
      cwd: root, encoding: "utf8", timeout: 10_000, killSignal: "SIGKILL",
    });
    assert.ifError(child.error);
    assert.equal(child.status, 0, child.stderr);
    const report = JSON.parse(child.stdout);
    assert.equal(report.changed, false);
    assert.equal(report.patchedParentSha256, "fc1ca6e1961ba005e554b1bc0de932d6454bf59bfaea03d02c7261dbdcafcdbd");
    assert.deepEqual(fs.readFileSync(queryPath), before);
  }
  assert.equal(sha256(before), "fc1ca6e1961ba005e554b1bc0de932d6454bf59bfaea03d02c7261dbdcafcdbd");
});

test("SDK ESM and CommonJS entry points load without creating a wallet or requesting an action", () => {
  const report = isolatedProbe(`
    import assert from 'node:assert/strict';
    import {createRequire} from 'node:module';
    const require=createRequire(${JSON.stringify(path.join(root, "package.json"))});
    const esm=await import('@meteorwallet/sdk');
    const cjs=require('@meteorwallet/sdk');
    for(const sdk of [esm,cjs]){
      assert.equal(typeof sdk.MeteorConnect,'function');
      assert.equal(typeof sdk.serializeMessageNep413,'function');
      assert.equal(typeof sdk.webpage_local_storage,'object');
    }
    console.log(JSON.stringify({node:process.version,esm:true,cjs:true}));
  `);
  assert.equal(report.esm, true);
  assert.equal(report.cjs, true);
});

test("secure Node and browser identifiers preserve the existing constant sizes and URL-safe alphabet", () => {
  const report = isolatedProbe(`
    import assert from 'node:assert/strict';
    const node=await import(${JSON.stringify(pathToFileURL(nanoidPath).href)});
    const browser=await import(${JSON.stringify(pathToFileURL(browserNanoidPath).href)});
    for(const generator of [node.nanoid,browser.nanoid]){
      assert.match(generator(),/^[A-Za-z0-9_-]{21}$/);
      for(const size of [6,14,21,24,32]){
        for(let i=0;i<20;i++)assert.match(generator(size),new RegExp('^[A-Za-z0-9_-]{'+size+'}$'));
      }
    }
    console.log(JSON.stringify({sizes:[6,14,21,24,32],defaultSize:21,node:true,browser:true}));
  `);
  assert.deepEqual(report.sizes, [6, 14, 21, 24, 32]);
});

test("negative non-secure sizes and zero custom sizes terminate in a process with a hard timeout", (t) => {
  const report = isolatedProbe(`
    import assert from 'node:assert/strict';
    const nonsecure=await import(${JSON.stringify(pathToFileURL(sdkRequire.resolve("nanoid/non-secure")).href)});
    const node=await import(${JSON.stringify(pathToFileURL(nanoidPath).href)});
    const browser=await import(${JSON.stringify(pathToFileURL(browserNanoidPath).href)});
    assert.equal(nonsecure.nanoid(-1),'');
    assert.equal(nonsecure.customAlphabet('ab',-1)(),'');
    for(const api of [node,browser]){
      assert.equal(api.customAlphabet('ab',0)(),'');
      assert.equal(api.customRandom('ab',0,size=>new Uint8Array(size))(),'');
    }
    console.log(JSON.stringify({negativeNonsecure:true,zeroCustom:true}));
  `);
  t.diagnostic(JSON.stringify(report));
});

test("an oversized Node size is rejected without corrupting subsequent identifiers", () => {
  const report = isolatedProbe(`
    import assert from 'node:assert/strict';
    const {nanoid}=await import(${JSON.stringify(pathToFileURL(nanoidPath).href)});
    assert.match(nanoid(),/^[A-Za-z0-9_-]{21}$/);
    assert.throws(()=>nanoid(2147483648),RangeError);
    for(let i=0;i<20;i++){
      const id=nanoid();
      assert.match(id,/^[A-Za-z0-9_-]{21}$/);
      assert.notEqual(id,'u'.repeat(21));
    }
    console.log(JSON.stringify({overflowRejected:true,subsequentGeneration:true}));
  `);
  assert.equal(report.subsequentGeneration, true);
});

test("the patched decoder and its CommonJS parent preserve reviewed valid and malformed input semantics", async () => {
  const { default: decode } = await import(pathToFileURL(decoderPath).href);
  const cases = [
    ["", ""], ["a+b", "a+b"], ["st%C3%A5le", "ståle"], ["%F0%9F%98%80", "😀"],
    ["%", "%"], ["%G0", "%G0"], ["%FE%FF", "\uFFFD\uFFFD"],
    ["%C2", "\uFFFD"], ["%C2%B5", "µ"], ["%ED%A0%80", "%ED%A0%80"],
    ["%252525", "%2525"], ["%25C2%zz", "%C2%zz"], ["%25%41%zz", "%A%zz"],
    ["%20%20%25%80", "  %%80"], ["%84%D7%25%88%90", "%84%D7%%88%90"],
  ];
  for (const [input, expected] of cases) assert.equal(decode(input), expected, input);
  for (const input of [undefined, null, 5, {}, [], new String("encoded")]) {
    assert.throws(() => decode(input), TypeError);
  }
  const query = sdkRequire("query-string");
  assert.deepEqual({ ...query.parse("x=a+b&y=a%2Bb") }, { x: "a b", y: "a+b" });
  assert.deepEqual({ ...query.parse("b=%&a=1&a=2") }, { a: ["1", "2"], b: "%" });
  assert.deepEqual({ ...query.parse("%C3%A5=%25C2%zz") }, { å: "%C2%zz" });
  assert.deepEqual({ ...query.parse("x=%C2&y=%FE%FF") }, { x: "\uFFFD", y: "\uFFFD\uFFFD" });
});

test("both decoder DoS regression families complete in a bounded child process", (t) => {
  const report = isolatedProbe(`
    import assert from 'node:assert/strict';
    const {default:decode}=await import(${JSON.stringify(pathToFileURL(decoderPath).href)});
    const timings=[];
    for(const count of [2048,4096,8192,16384]){
      const input='%FF'.repeat(count);
      const start=performance.now();
      assert.equal(decode(input),input);
      const ms=performance.now()-start;
      assert.ok(ms<5000,'contiguous malformed run exceeded its time budget');
      timings.push({family:'contiguous-malformed',bytes:input.length,ms});
    }
    for(const count of [4000,8000,16000,32000]){
      let input='';
      for(let i=0;i<count;i++){
        const high=Math.floor(i/256).toString(16).padStart(2,'0');
        const low=(i%256).toString(16).padStart(2,'0');
        input+='%'+high+'%'+low+'x';
      }
      input+='%zz';
      const start=performance.now();
      assert.ok(decode(input).endsWith('%zz'));
      const ms=performance.now()-start;
      assert.ok(ms<5000,'distinct encoded runs exceeded their time budget');
      timings.push({family:'distinct-runs',bytes:input.length,ms});
    }
    console.log(JSON.stringify({node:process.version,timings}));
  `);
  assert.equal(report.timings.length, 8);
  t.diagnostic(JSON.stringify(report));
});

test("Meteor popup query serialization retains the reviewed double-encoded page URI", () => {
  const query = sdkRequire("query-string");
  const pageUri = "https://defiaudit.loc.cc/?x=%25#fragment";
  const connectionUid = "A".repeat(21);
  const serialized = query.stringify({ source: "website_post_message", connectionUid,
    pageUri: encodeURIComponent(pageUri) });
  assert.equal(serialized, `connectionUid=${connectionUid}&pageUri=https%253A%252F%252Fdefiaudit.loc.cc%252F%253Fx%253D%252525%2523fragment&source=website_post_message`);
  const popup = new URL(`https://wallet.meteorwallet.app/connect/testnet/login?${serialized}`);
  assert.equal(popup.searchParams.get("connectionUid"), connectionUid);
  assert.equal(popup.searchParams.get("pageUri"), encodeURIComponent(pageUri));
  assert.equal(decodeURIComponent(popup.searchParams.get("pageUri")), pageUri);
});

test("a browser-targeted bundle uses secure browser Nano ID and the patched parent decoder", async (t) => {
  const entry = "\0sentinel-dependency-browser-probe";
  const bundle = await rolldown({
    input: entry,
    platform: "browser",
    plugins: [{
      name: "sentinel-dependency-probe",
      resolveId(id) {
        if (id === entry) return id;
        if (id === "nanoid") return browserNanoidPath;
        if (id === "query-string") return queryPath;
      },
      load(id) {
        if (id === entry) return `
          import {nanoid} from 'nanoid';
          import {parse,stringify} from 'query-string';
          export function probe(){return {
            id:nanoid(),parsed:parse('x=a+b&y=%25C2%zz'),serialized:stringify({x:'a+b'})
          };}
        `;
      },
    }],
  });
  try {
    const generated = await bundle.generate({ format: "es" });
    const chunks = generated.output.filter((item) => item.type === "chunk");
    assert.equal(chunks.length, 1);
    const modules = Object.keys(chunks[0].modules);
    assert.ok(modules.includes(browserNanoidPath));
    assert.ok(modules.includes(decoderPath));
    assert.ok(!modules.includes(nanoidPath));
    assert.doesNotMatch(chunks[0].code, /node:crypto/);
    const { probe } = await import(`data:text/javascript;base64,${Buffer.from(chunks[0].code).toString("base64")}`);
    const result = probe();
    assert.match(result.id, /^[A-Za-z0-9_-]{21}$/);
    assert.deepEqual({ ...result.parsed }, { x: "a b", y: "%C2%zz" });
    assert.equal(result.serialized, "x=a%2Bb");
    t.diagnostic(JSON.stringify({ browserTargetModules: modules.length, bytes: Buffer.byteLength(chunks[0].code) }));
  } finally {
    await bundle.close();
  }
});
