"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const {webcrypto} = require("node:crypto");
const vm = require("node:vm");
const context = {URL, TextDecoder, Uint8Array, structuredClone};
vm.createContext(context);
vm.runInContext(fs.readFileSync(`${__dirname}/../src/policy.js`, "utf8"), context);
vm.runInContext(fs.readFileSync(`${__dirname}/../src/inspector.js`, "utf8"), context);
vm.runInContext(fs.readFileSync(`${__dirname}/../src/formatter.js`, "utf8"), context);

const {ScriptPolicy, ScriptInspector, ScriptFormatter} = context;
const manifest = JSON.parse(fs.readFileSync(`${__dirname}/../manifest.json`, "utf8"));
const staticRules = JSON.parse(fs.readFileSync(`${__dirname}/../src/rules.json`, "utf8"));
const popupHtml = fs.readFileSync(`${__dirname}/../src/popup.html`, "utf8");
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
assert.match(popupHtml, /id="popup-title">YesScript<\/h1>/);
assert.match(popupHtml, /id="scan-limit-kib"[^>]+min="64" max="15360"/);
assert.match(fs.readFileSync(`${__dirname}/../src/popup.js`, "utf8"),
  /quip\.textContent = ` - \$\{selectedQuip\}`/);
assert.match(popupHtml, /name="security-level" value="low"/);
assert.match(popupHtml, /name="security-level" value="medium"/);
assert.match(popupHtml, /name="security-level" value="high"/);
assert.match(popupHtml, /name="security-level" value="paranoid"/);
assert.ok(popupHtml.indexOf('value="paranoid"') < popupHtml.indexOf('id="scan-limit-form"'));
assert.doesNotMatch(popupHtml, /id="export-(?:json|csv)"/);
assert.doesNotMatch(popupHtml, /data-analysis-test=/);
assert.match(popupHtml, /id="protection-mode"/);
assert.match(popupHtml, /id="site-protection-mode"/);
assert.match(popupHtml, /id="site-inherit"/);
const popupScript = fs.readFileSync(`${__dirname}/../src/popup.js`, "utf8");
assert.doesNotMatch(popupScript, /exportFindings|export-json|export-csv/);

const rules = ScriptPolicy.buildRules({
  allowedUrls: ["https://example.test/a.js?version=1"],
  autoAllowedUrls: ["https://example.test/clean.js"],
  blockedUrls: ["https://example.test/a.js?version=1"],
});
assert.equal(rules.length, 2);
assert.equal(rules[0].action.type, "allow");
assert.equal(rules[0].condition.urlFilter, "|https://example.test/clean.js|");
assert.equal(rules[1].action.type, "block");
assert.equal(rules[1].priority, 3);
assert.match(rules[1].condition.urlFilter, /version=1/);
assert.equal(ScriptPolicy.normalizeScriptUrl("https://EXAMPLE.test/a.js"),
  "https://example.test/a.js");
assert.equal(ScriptPolicy.buildRules({
  blockedUrls:["https://example.test/a*.js"],
})[0].condition.regexFilter, "^https://example\\.test/a\\*\\.js$");
assert.equal(ScriptPolicy.buildRules({}).length, 0);
const siteOnlyRules = ScriptPolicy.buildRules({
  protectionEnabled:false,
  siteProtection:{"example.test":true},
  siteAutoAllowedUrls:{"example.test":["https://example.test/clean.js"]},
});
assert.ok(siteOnlyRules.some(rule =>
  rule.action.type === "block" &&
  rule.condition.initiatorDomains?.includes("example.test")
));
assert.ok(siteOnlyRules.some(rule =>
  rule.action.type === "allow" &&
  rule.condition.initiatorDomains?.includes("example.test") &&
  rule.condition.urlFilter?.includes("clean.js")
));
const disabledSiteRules = ScriptPolicy.buildRules({
  protectionEnabled:true,
  siteProtection:{"example.test":false},
});
assert.ok(disabledSiteRules.some(rule =>
  rule.action.type === "allow" &&
  rule.condition.initiatorDomains?.includes("example.test")
));
const nestedSiteRules = ScriptPolicy.buildRules({
  protectionEnabled:true,
  siteProtection:{"example.test":false,"child.example.test":true},
});
assert.ok(nestedSiteRules.some(rule =>
  rule.action.type === "block" && rule.priority === 3 &&
  rule.condition.initiatorDomains?.includes("child.example.test")
));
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
assert.equal(scan.version, ScriptInspector.VERSION);
assert.equal(scan.verdict, "suspicious");
assert.ok(scan.rules.includes("eval-decoder"));
assert.equal(scan.stats.evalSinks, 1);
assert.equal(scan.stats.decoderCalls, 1);
assert.equal(scan.stats.base64Strings, 1);
assert.ok(scan.evidence.some(item =>
  item.line === 1 && item.signals.includes("eval/Function") &&
  item.signals.includes("Base64 literal")
));
assert.ok(scan.evidence.some(item =>
  item.matches?.some(match => match.start === sample.indexOf("eval"))
));
assert.ok(scan.evidence[0].text.includes("eval(atob("));
assert.ok(scan.evidence[0].fullText.includes("eval(atob("));
assert.equal(scan.evidence[0].truncated, false);
assert.doesNotThrow(() => structuredClone(scan));
for (const evasion of [
  "window['ev'+'al'](payload);",
  "(0, eval)(payload);",
  "Reflect.apply(eval, null, [payload]);",
  "[].constructor.constructor(payload)();",
]) {
  assert.equal(ScriptInspector.analyze(evasion, {tests:["execution"]}).verdict,
    "suspicious", evasion);
}
assert.equal(ScriptInspector.analyze("const callback = call;", {
  tests:["execution"],
}).verdict, "no heuristic match");
assert.equal(ScriptInspector.analyze(
  'const generatedToken = "4f0a92cc1738bb56e10d";',
  {tests:["obfuscation"]},
).rules.includes("high-entropy-obfuscation"), false);
assert.deepEqual(
  Array.from(ScriptInspector.SECURITY_LEVELS.medium.tests),
  ["execution","decoders","injection"],
);
assert.deepEqual(
  Array.from(ScriptInspector.SECURITY_LEVELS.paranoid.tests).sort(),
  ["behavior","decoders","execution","injection","obfuscation"],
);
assert.ok(ScriptInspector.analyze(
  "document.write('<script src=' + url);", {tests:["injection"]})
  .rules.includes("document-injection"));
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
assert.equal(ScriptInspector.analyze(
  `const regex = /[//]/; eval(atob("${"A".repeat(64)}"));`).verdict,
  "suspicious");
assert.equal(ScriptInspector.analyze(`// ${sample}\nconst safe = true;`).verdict,
  "no heuristic match");
assert.ok(ScriptInspector.TESTS.every(test =>
  typeof test.defaultEnabled === "boolean" && test.id
));
assert.throws(() => ScriptInspector.normalizeTests(["not-a-test"]),
  /Unknown analysis test category/);
const packerScan = ScriptInspector.analyze("var _0x12ab = 1;", {
  tests:["obfuscation"],
});
assert.ok(packerScan.rules.includes("packer-signature"));
assert.ok(!ScriptInspector.analyze("var _0x12ab = 1;").rules.includes("packer-signature"));
const behaviorScan = ScriptInspector.analyze(
  "document.cookie; fetch('/collect');", {tests:["behavior"]});
assert.ok(behaviorScan.rules.includes("exfiltration-behavior"));
assert.ok(!ScriptInspector.analyze(
  "document.cookie; fetch('/collect');").rules.includes("exfiltration-behavior"));
const disabledScan = ScriptInspector.analyze(sample, {tests:["injection"]});
assert.equal(disabledScan.verdict, "no heuristic match");
assert.equal(disabledScan.stats.decoderCalls, 0);
assert.equal(disabledScan.stats.base64Strings, 0);
const lowSignalScan = ScriptInspector.analyze(`const note = "\\x41\\x42\\x43\\x44";`);
assert.equal(lowSignalScan.verdict, "no heuristic match");
assert.equal(lowSignalScan.stats.hexCount, 4);
assert.ok(lowSignalScan.evidence.some(item => item.signals.includes("hex escapes")));
assert.equal(ScriptInspector.analyze("x".repeat(20), {maxSize: 10}).reason, "too-large");
const prettySource = ScriptFormatter.format("function f(){return {a:1,b:2};}");
assert.match(prettySource, /function f\(\)\s*\{\n/);
assert.match(prettySource, /return \{\n/);
assert.match(prettySource, /a:1,\s*b:2/);
const mappedPrettySource = ScriptFormatter.formatWithMap("function f(){eval('x');}");
assert.equal(mappedPrettySource.sourceMap.length, mappedPrettySource.code.length);
const formattedEvalPosition = mappedPrettySource.sourceMap.indexOf(
  "function f(){eval('x');}".indexOf("eval")
);
assert.ok(formattedEvalPosition >= 0);
assert.equal(mappedPrettySource.code.slice(formattedEvalPosition, formattedEvalPosition + 4),
  "eval");
const regexSource = "const pattern=/[{}\\/\\/]/gi;const safe=true;";
const formattedRegexSource = ScriptFormatter.format(regexSource);
assert.ok(formattedRegexSource.includes("/[{}\\/\\/]/gi"));
assert.ok(formattedRegexSource.includes("const safe=true;"));
assert.match(popupHtml, /Formatted for review only/);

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
  const fetchOptions = [];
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
    TextEncoder,
    Uint8Array,
    AbortController,
    crypto:webcrypto,
    setTimeout,
    clearTimeout,
    console,
    chrome: api,
    importScripts: (...files) => {
      for (const file of files) {
        vm.runInContext(fs.readFileSync(`${__dirname}/../src/${file}`, "utf8"), background);
      }
    },
    fetch: async (url, options) => {
      fetchCount++;
      fetchOptions.push(options);
      if (url.includes("html-error")) {
        return new Response("<html>error</html>", {
          headers:{"content-type":"text/html"},
        });
      }
      if (url.includes("large.js")) {
        return new Response("x".repeat(70 * 1024), {
          headers:{"content-type":"application/javascript"},
        });
      }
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
  assert.equal(stateResponse.result.securityLevel, "medium");
  assert.equal(stateResponse.result.scanLimitKiB, 512);
  assert.ok(stateResponse.result.sourceUrls.includes("https://example.test/clean.js"));
  assert.ok(stateResponse.result.autoAllowedUrls.includes("https://example.test/clean.js"));
  assert.equal(stateResponse.result.autoAllowedUrls.length, 101);
  assert.ok(dynamicRules.some(rule =>
    rule.action.type === "allow" && rule.condition.urlFilter.includes("clean.js")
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
  assert.ok(fetchOptions.every(options =>
    options.redirect === "follow" && options.signal instanceof AbortSignal
  ));
  listeners.beforeRequest({
    tabId:7,
    type:"script",
    url:"https://example.test/html-error.js",
  });
  await new Promise(resolve => setTimeout(resolve, 20));
  const contentTypeState = await send({type:"getState",tabId:7});
  const contentTypeItem = contentTypeState.result.observed.find(item =>
    item.url === "https://example.test/html-error.js"
  );
  assert.equal(contentTypeItem.scan.verdict, "error");
  assert.match(contentTypeItem.scan.reason, /Unexpected content type/);
  const firstScan = stateResponse.result.observed.find(item =>
    item.url === "https://example.test/clean.js"
  ).scan;
  assert.match(firstScan.sha256, /^[a-f0-9]{64}$/);
  const testsResponse = await send({
    type:"setSecurityLevel",
    level:"high",
    tabId:7,
  });
  assert.equal(testsResponse.result.securityLevel, "high");
  assert.deepEqual(Array.from(testsResponse.result.analysisTests),
    ["decoders","execution","injection","obfuscation"]);
  const updatedState = await send({type:"getState",tabId:7});
  assert.equal(updatedState.result.securityLevel, "high");
  assert.deepEqual(Array.from(updatedState.result.analysisTests),
    ["decoders","execution","injection","obfuscation"]);
  const paranoidResponse = await send({
    type:"setSecurityLevel",
    level:"paranoid",
    tabId:7,
  });
  assert.equal(paranoidResponse.result.securityLevel, "paranoid");
  assert.equal(paranoidResponse.result.analysisTests.length, 5);
  const invalidLevelResponse = await send({
    type:"setSecurityLevel",
    level:"extreme",
    tabId:7,
  });
  assert.equal(invalidLevelResponse.ok, false);
  assert.match(invalidLevelResponse.error, /Unknown security level/);
  const inheritedLevelResponse = await send({
    type:"setSecurityLevel",
    level:"toString",
    tabId:7,
  });
  assert.equal(inheritedLevelResponse.ok, false);
  assert.match(inheritedLevelResponse.error, /Unknown security level/);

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
    rule.action.type === "allow" && rule.condition.urlFilter?.includes("version=1")
  ));
  const revokeResponse = await send({
    type: "revokeExact",
    url: "https://example.test/a.js?version=1",
  });
  assert.equal(revokeResponse.ok, true);
  assert.ok(dynamicRules.some(rule =>
    rule.action.type === "block" && rule.condition.urlFilter?.includes("version=1")
  ));
  const cleanRevokeResponse = await send({
    type: "revokeExact",
    url: "https://example.test/clean.js",
  });
  assert.equal(cleanRevokeResponse.ok, true);
  assert.ok(dynamicRules.some(rule =>
    rule.action.type === "block" && rule.condition.urlFilter?.includes("clean.js")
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
  const siteProtectionResponse = await send({
    type:"setSiteProtection",
    enabled:true,
    siteHost:"example.test",
    tabId:7,
  });
  assert.equal(siteProtectionResponse.ok, true);
  assert.equal(siteProtectionResponse.result.protectionEnabledOnSite, true);
  listeners.beforeRequest({
    tabId:7,
    type:"script",
    url:"https://example.test/clean-site.js",
    initiator:"https://example.test/",
  });
  await new Promise(resolve => setTimeout(resolve, 30));
  const siteState = await send({
    type:"getState",tabId:7,siteHost:"example.test",
  });
  assert.equal(siteState.result.protectionEnabled, false);
  assert.equal(siteState.result.protectionEnabledOnSite, true);
  assert.ok(siteState.result.siteAutoAllowedUrls["example.test"]
    .includes("https://example.test/clean-site.js"));
  assert.ok(dynamicRules.some(rule =>
    rule.action.type === "allow" &&
    rule.condition.initiatorDomains?.includes("example.test") &&
    rule.condition.urlFilter?.includes("clean-site.js")
  ));
  const siteRevoke = await send({
    type:"revokeExact",
    url:"https://example.test/clean-site.js",
    tabId:7,
    siteHost:"example.test",
  });
  assert.equal(siteRevoke.ok, true);
  assert.ok(dynamicRules.some(rule =>
    rule.action.type === "block" &&
    rule.condition.initiatorDomains?.includes("example.test") &&
    rule.condition.urlFilter?.includes("clean-site.js")
  ));
  const siteAllow = await send({
    type:"allowExact",
    url:"https://example.test/clean-site.js",
    tabId:7,
    siteHost:"example.test",
  });
  assert.equal(siteAllow.ok, true);
  assert.ok(dynamicRules.some(rule =>
    rule.action.type === "allow" &&
    rule.condition.initiatorDomains?.includes("example.test") &&
    rule.condition.urlFilter?.includes("clean-site.js")
  ));
  const enabledResponse = await send({type: "setProtection", enabled: true, tabId: 7});
  assert.equal(enabledResponse.result.protectionEnabled, true);
  assert.ok(enabledRulesets.includes("block_scripts"));
  assert.ok(local.autoAllowedUrls.includes("https://example.test/clean-off.js"));
  assert.ok(dynamicRules.some(rule => rule.action.type === "block"));
  const siteDisabledResponse = await send({
    type:"setSiteProtection",
    enabled:false,
    siteHost:"example.test",
    tabId:7,
  });
  assert.equal(siteDisabledResponse.result.protectionEnabledOnSite, false);
  assert.ok(dynamicRules.some(rule =>
    rule.action.type === "allow" &&
    rule.condition.initiatorDomains?.includes("example.test")
  ));
  const inheritSiteResponse = await send({
    type:"setSiteProtection",
    enabled:null,
    siteHost:"example.test",
    tabId:7,
  });
  assert.equal(inheritSiteResponse.result.protectionEnabledOnSite, true);

  const setSmallLimit = await send({
    type:"setScanLimit",
    scanLimitKiB:64,
    tabId:7,
  });
  assert.equal(setSmallLimit.ok, true);
  assert.equal(setSmallLimit.result.scanLimitKiB, 64);
  listeners.beforeRequest({
    tabId:7,
    type:"script",
    url:"https://example.test/large.js",
  });
  await new Promise(resolve => setTimeout(resolve, 40));
  let largeState = await send({type:"getState",tabId:7});
  let largeItem = largeState.result.observed.find(item =>
    item.url === "https://example.test/large.js"
  );
  assert.equal(largeItem.scan.verdict, "skipped");
  assert.equal(largeItem.scan.reason, "Source exceeds the 64 KiB scan limit.");

  const rejectInvalidLimit = await send({
    type:"setScanLimit",
    scanLimitKiB:15361,
    tabId:7,
  });
  assert.equal(rejectInvalidLimit.ok, false);
  assert.match(rejectInvalidLimit.error, /64 to 15360 KiB/);

  const setLargerLimit = await send({
    type:"setScanLimit",
    scanLimitKiB:128,
    tabId:7,
  });
  assert.equal(setLargerLimit.ok, true);
  largeState = await send({type:"getState",tabId:7});
  largeItem = largeState.result.observed.find(item =>
    item.url === "https://example.test/large.js"
  );
  assert.equal(largeItem.scan.verdict, "no heuristic match");
  assert.equal(largeState.result.scanLimitKiB, 128);
  const setMaximumLimit = await send({
    type:"setScanLimit",
    scanLimitKiB:15360,
    tabId:7,
  });
  assert.equal(setMaximumLimit.ok, true);
  assert.equal(setMaximumLimit.result.scanLimitKiB, 15360);
}

testBackgroundFlow().then(
  () => console.log("YesScript tests passed"),
  error => {
    console.error(error);
    process.exitCode = 1;
  }
);
