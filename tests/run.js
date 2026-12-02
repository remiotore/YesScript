"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const context = {URL, TextDecoder, Uint8Array, structuredClone};
vm.createContext(context);
vm.runInContext(fs.readFileSync(`${__dirname}/../src/policy.js`, "utf8"), context);
vm.runInContext(fs.readFileSync(`${__dirname}/../src/inspector.js`, "utf8"), context);
vm.runInContext(fs.readFileSync(`${__dirname}/../src/formatter.js`, "utf8"), context);

const {ScriptPolicy, ScriptInspector, ScriptFormatter} = context;
const manifest = JSON.parse(fs.readFileSync(`${__dirname}/../manifest.json`, "utf8"));
const staticRules = JSON.parse(fs.readFileSync(`${__dirname}/../src/rules.json`, "utf8"));
assert.equal(manifest.name, "YesScript");
assert.equal(manifest.action.default_title, "YesScript");
assert.equal(manifest.browser_specific_settings.gecko.id, "yesscript@example.org");
for (const path of [
  ...Object.values(manifest.icons),
  ...Object.values(manifest.action.default_icon),
  manifest.background.service_worker,
  ...manifest.background.scripts,
  manifest.action.default_popup,
  manifest.declarative_net_request.rule_resources[0].path,
]) {
  assert.ok(fs.existsSync(`${__dirname}/../${path}`), `Missing manifest asset: ${path}`);
}
for (const size of [16, 32, 48, 96, 128]) {
  const icon = fs.readFileSync(`${__dirname}/../${manifest.icons[size]}`);
  assert.equal(icon.readUInt32BE(16), size);
  assert.equal(icon.readUInt32BE(20), size);
}
assert.equal(manifest.action.default_icon["16"], manifest.icons["16"]);
assert.equal(manifest.action.default_icon["32"], manifest.icons["32"]);
assert.equal(manifest.background.service_worker, "src/service-worker.js");
assert.deepEqual(manifest.background.scripts, [
  "src/policy.js", "src/inspector.js", "src/background.js",
]);
assert.equal(manifest.minimum_chrome_version, "121");
assert.equal(manifest.browser_specific_settings.gecko.strict_min_version, "128.0");
assert.equal(manifest.declarative_net_request.rule_resources[0].id, "block_scripts");
assert.equal(staticRules.length, 1);
assert.deepEqual(staticRules[0].condition.resourceTypes, ["script"]);

const rules = ScriptPolicy.buildRules({
  allowedUrls: ["https://example.test/a.js?version=1"],
  autoAllowedUrls: ["https://example.test/clean.js"],
  blockedUrls: ["https://example.test/a.js?version=1"],
});
assert.equal(rules.length, 2);
assert.equal(rules[0].action.type, "allow");
assert.ok(rules[0].condition.regexFilter.includes("clean\\.js"));
assert.equal(rules[1].action.type, "block");
assert.equal(rules[1].priority, 3);
assert.match(rules[1].condition.regexFilter, /version=1/);
assert.equal(ScriptPolicy.buildRules({}).length, 0);
assert.throws(() => ScriptPolicy.buildRules({
  allowedUrls: ["javascript:alert(1)"],
}));
const manyCleanRules = ScriptPolicy.buildRules({
  autoAllowedUrls: Array.from({length: 150}, (_, index) =>
    `https://example.test/${index}.js`),
});
assert.equal(manyCleanRules.length, 150);
assert.throws(() => ScriptPolicy.buildRules({
  autoAllowedUrls: Array.from({length: ScriptPolicy.MAX_ALLOWED_URLS + 1}, (_, index) =>
    `https://example.test/${index}.js`),
}));
assert.throws(() => ScriptPolicy.buildRules({
  autoAllowedUrls: Array.from({length: 3000}, (_, index) =>
    `https://example.test/allowed-${index}.js`),
  blockedUrls: Array.from({length: 2001}, (_, index) =>
    `https://example.test/blocked-${index}.js`),
}));

const sample = `eval(atob("${"A".repeat(64)}"));`;
const scan = ScriptInspector.analyze(sample);
assert.equal(scan.verdict, "suspicious");
assert.ok(scan.rules.includes("eval-decoder"));
assert.equal(scan.stats.evalSinks, 1);
assert.equal(scan.stats.decoderCalls, 1);
assert.equal(scan.stats.base64Strings, 1);
assert.ok(scan.evidence.some(item =>
  item.line === 1 && item.signals.includes("eval/Function") &&
  item.signals.includes("Base64 literal")
));
assert.ok(scan.evidence[0].text.includes("eval(atob("));
assert.ok(scan.evidence[0].fullText.includes("eval(atob("));
assert.equal(scan.evidence[0].truncated, false);
assert.doesNotThrow(() => structuredClone(scan));
const longLineScan = ScriptInspector.analyze(
  `eval(atob("${"A".repeat(64)}"));${"x".repeat(2000)}`
);
assert.equal(longLineScan.verdict, "suspicious");
assert.equal(longLineScan.evidence[0].truncated, true);
assert.ok(longLineScan.evidence[0].fullText.length > longLineScan.evidence[0].text.length);
const multiLineScan = ScriptInspector.analyze(
  Array(7).fill(`eval(atob("${"A".repeat(64)}"));`).join("\n")
);
assert.equal(multiLineScan.evidence.length, 7);
assert.equal(ScriptInspector.analyze(`// ${sample}\nconst safe = true;`).verdict,
  "no heuristic match");
const lowSignalScan = ScriptInspector.analyze(`const note = "\\x41\\x42\\x43\\x44";`);
assert.equal(lowSignalScan.verdict, "no heuristic match");
assert.equal(lowSignalScan.stats.hexCount, 4);
assert.ok(lowSignalScan.evidence.some(item => item.signals.includes("hex escapes")));
assert.equal(ScriptInspector.analyze("x".repeat(20), {maxSize: 10}).reason, "too-large");
const prettySource = ScriptFormatter.format("function f(){return {a:1,b:2};}");
assert.match(prettySource, /function f\(\)\s*\{\n/);
assert.match(prettySource, /return \{\n/);
assert.match(prettySource, /a:1,\s*b:2/);

async function testBackgroundFlow() {
  const listeners = {};
  const local = {
    autoAllowedUrls: Array.from({length: 100}, (_, index) =>
      `https://prior.example/${index}.js`),
  };
  const session = {};
  let dynamicRules = [];
  let enabledRulesets = ["block_scripts"];
  let rejectAllowRules = false;
  let fetchCount = 0;
  const api = {
    runtime: {
      id: "extension-id",
      onInstalled: {addListener: listener => listeners.installed = listener},
      onStartup: {addListener: listener => listeners.startup = listener},
      onMessage: {addListener: listener => listeners.message = listener},
    },
    storage: {
      local: {
        get: async defaults => Object.fromEntries(Object.entries(defaults).map(([key, fallback]) =>
          [key, Object.hasOwn(local, key) ? local[key] : fallback])),
        set: async values => Object.assign(local, values),
      },
      session: {
        get: async defaults => Object.fromEntries(Object.entries(defaults).map(([key, fallback]) =>
          [key, Object.hasOwn(session, key) ? session[key] : fallback])),
        set: async values => Object.assign(session, values),
      },
    },
    declarativeNetRequest: {
      getDynamicRules: async () => dynamicRules,
      updateDynamicRules: async ({removeRuleIds, addRules}) => {
        if (rejectAllowRules && addRules.some(rule => rule.action.type === "allow")) {
          throw new Error("Dynamic allow-rule update failed");
        }
        dynamicRules = dynamicRules.filter(rule => !removeRuleIds.includes(rule.id));
        dynamicRules.push(...addRules);
      },
      updateEnabledRulesets: async ({enableRulesetIds, disableRulesetIds}) => {
        enabledRulesets = enabledRulesets.filter(id => !disableRulesetIds.includes(id));
        enabledRulesets.push(...enableRulesetIds.filter(id => !enabledRulesets.includes(id)));
      },
    },
    webRequest: {
      onBeforeRequest: {addListener: listener => listeners.beforeRequest = listener},
    },
  };
  const background = {
    URL,
    TextDecoder,
    Uint8Array,
    console,
    chrome: api,
    importScripts: (...files) => {
      for (const file of files) {
        vm.runInContext(fs.readFileSync(`${__dirname}/../src/${file}`, "utf8"), background);
      }
    },
    fetch: async url => {
      fetchCount++;
      return new Response(url.includes("clean") ? "const safe = true;" : sample);
    },
    Response,
  };
  vm.createContext(background);
  vm.runInContext(fs.readFileSync(`${__dirname}/../src/service-worker.js`, "utf8"), background);
  await listeners.installed();

  listeners.beforeRequest({
    tabId: 7,
    type: "script",
    url: "https://example.test/a.js?version=1",
  });
  listeners.beforeRequest({
    tabId: 7,
    type: "script",
    url: "https://example.test/clean.js",
  });
  listeners.beforeRequest({
    tabId: 7,
    type: "script",
    url: "http://example.test/insecure.js",
  });
  await new Promise(resolve => setTimeout(resolve, 20));
  const send = message => new Promise(resolve =>
    listeners.message(message, {id: api.runtime.id}, response => resolve(response))
  );
  let stateResponse = await send({type: "getState", tabId: 7});
  for (let attempt = 0; attempt < 10 &&
      !stateResponse.result.sourceUrls.includes("https://example.test/clean.js"); attempt++) {
    await new Promise(resolve => setTimeout(resolve, 10));
    stateResponse = await send({type: "getState", tabId: 7});
  }
  assert.equal(stateResponse.ok, true);
  assert.equal(stateResponse.result.observed.length, 3);
  assert.equal(stateResponse.result.protectionEnabled, true);
  assert.ok(stateResponse.result.sourceUrls.includes("https://example.test/clean.js"));
  assert.ok(stateResponse.result.autoAllowedUrls.includes("https://example.test/clean.js"));
  assert.equal(stateResponse.result.autoAllowedUrls.length, 101);
  assert.ok(dynamicRules.some(rule =>
    rule.action.type === "allow" && rule.condition.regexFilter.includes("clean\\.js")
  ));
  assert.ok(stateResponse.result.observed.some(item =>
    item.url === "http://example.test/insecure.js" && item.scan.verdict === "insecure"
  ));
  assert.ok(enabledRulesets.includes("block_scripts"));
  const sourceResponse = await send({
    type: "getSource",
    url: "https://example.test/clean.js",
    tabId: 7,
  });
  assert.equal(sourceResponse.ok, true);
  assert.equal(sourceResponse.result.source, "const safe = true;");

  rejectAllowRules = true;
  listeners.beforeRequest({
    tabId: 7,
    type: "script",
    url: "https://example.test/clean-failed.js",
  });
  await new Promise(resolve => setTimeout(resolve, 20));
  const failedAllowState = await send({type: "getState", tabId: 7});
  const failedAllowItem = failedAllowState.result.observed.find(item =>
    item.url === "https://example.test/clean-failed.js"
  );
  assert.equal(failedAllowItem.scan.verdict, "no heuristic match");
  assert.match(failedAllowItem.scan.allowError, /Dynamic allow-rule update failed/);
  rejectAllowRules = false;

  const scanResponse = await send({
    type: "scan",
    url: "https://example.test/a.js?version=1",
    tabId: 7,
  });
  assert.equal(scanResponse.ok, true);
  assert.equal(scanResponse.result.verdict, "suspicious");
  assert.doesNotThrow(() => structuredClone(scanResponse.result));
  const completedFetchCount = fetchCount;
  const cachedScanResponse = await send({
    type: "scan",
    url: "https://example.test/a.js?version=1",
    tabId: 7,
  });
  assert.equal(cachedScanResponse.result.verdict, "suspicious");
  assert.equal(fetchCount, completedFetchCount);

  const allowResponse = await send({
    type: "allowExact",
    url: "https://example.test/a.js?version=1",
    tabId: 7,
  });
  assert.equal(allowResponse.ok, true);
  assert.ok(dynamicRules.some(rule =>
    rule.action.type === "allow" && rule.condition.regexFilter.includes("version=1")
  ));
  const revokeResponse = await send({
    type: "revokeExact",
    url: "https://example.test/a.js?version=1",
  });
  assert.equal(revokeResponse.ok, true);
  assert.ok(dynamicRules.some(rule =>
    rule.action.type === "block" && rule.condition.regexFilter.includes("version=1")
  ));
  const cleanRevokeResponse = await send({
    type: "revokeExact",
    url: "https://example.test/clean.js",
  });
  assert.equal(cleanRevokeResponse.ok, true);
  assert.ok(dynamicRules.some(rule =>
    rule.action.type === "block" && rule.condition.regexFilter.includes("clean\\.js")
  ));

  listeners.beforeRequest({
    tabId: 7,
    type: "main_frame",
    url: "https://example.test/",
  });
  listeners.beforeRequest({
    tabId: 7,
    type: "script",
    url: "https://example.test/clean.js",
  });
  await new Promise(resolve => setTimeout(resolve, 20));
  const reloadedState = await send({type: "getState", tabId: 7});
  assert.equal(reloadedState.result.observed.length, 1);
  assert.equal(reloadedState.result.observed[0].scan.verdict, "no heuristic match");
  assert.ok(reloadedState.result.observed[0].firstSeen >
    reloadedState.result.observed[0].scannedAt);
  assert.equal(fetchCount, completedFetchCount);

  const disabledResponse = await send({type: "setProtection", enabled: false, tabId: 7});
  assert.equal(disabledResponse.result.protectionEnabled, false);
  assert.deepEqual(dynamicRules, []);
  assert.ok(!enabledRulesets.includes("block_scripts"));
  listeners.beforeRequest({
    tabId: 7,
    type: "script",
    url: "https://example.test/clean-off.js",
  });
  await new Promise(resolve => setTimeout(resolve, 10));
  const offScanResponse = await send({
    type: "scan",
    url: "https://example.test/clean-off.js",
    tabId: 7,
  });
  assert.equal(offScanResponse.result.verdict, "no heuristic match");
  assert.ok(!local.autoAllowedUrls.includes("https://example.test/clean-off.js"));
  const enabledResponse = await send({type: "setProtection", enabled: true, tabId: 7});
  assert.equal(enabledResponse.result.protectionEnabled, true);
  assert.ok(enabledRulesets.includes("block_scripts"));
  assert.ok(local.autoAllowedUrls.includes("https://example.test/clean-off.js"));
  assert.ok(dynamicRules.some(rule => rule.action.type === "block"));
}

testBackgroundFlow().then(
  () => console.log("YesScript tests passed"),
  error => {
    console.error(error);
    process.exitCode = 1;
  }
);
