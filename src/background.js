"use strict";

const api = globalThis.browser || globalThis.chrome;
const DEFAULT_STATE = {
  protectionEnabled: true,
  allowedUrls: [],
  autoAllowedUrls: [],
  blockedUrls: [],
  securityLevel: "medium",
  analysisTests: ScriptInspector.DEFAULT_TESTS,
  scanLimitKiB: 512,
  siteProtection: {},
  siteAutoAllowedUrls: {},
  siteBlockedUrls: {},
};
const MAX_OBSERVED = 300;
const MAX_SCAN_CACHE = 300;
const MIN_SCAN_LIMIT_KIB = 64;
const MAX_SCAN_LIMIT_KIB = 15 * 1024;
const MAX_CACHED_SOURCE_CHARS = 15 * 1024 * 1024;
let observeQueue = Promise.resolve();
let observedWriteQueue = Promise.resolve();
let scanCacheWriteQueue = Promise.resolve();
let noMatchAllowQueue = Promise.resolve();
let initialization;
const inFlightScans = new Map();

async function getState() {
  const [stored, session] = await Promise.all([
    api.storage.local.get({...DEFAULT_STATE, securityLevel:null, scanCache: [], sourceMeta: []}),
    api.storage.session.get({observed: []}),
  ]);
  const securityLevel = ScriptInspector.isSecurityLevel(stored.securityLevel)
    ? stored.securityLevel : DEFAULT_STATE.securityLevel;
  return {
    ...DEFAULT_STATE,
    ...stored,
    securityLevel,
    analysisTests: ScriptInspector.normalizeTests(
      ScriptInspector.SECURITY_LEVELS[securityLevel].tests
    ),
    scanCache: stored.scanCache || [],
    sourceMeta: stored.sourceMeta || [],
    observed: session.observed || [],
  };
}

function sameTests(first, second) {
  const normalize = tests => ScriptInspector.normalizeTests(
    Array.isArray(tests) ? tests : ScriptInspector.DEFAULT_TESTS
  );
  return JSON.stringify(normalize(first)) === JSON.stringify(normalize(second));
}

function reusableScan(entry, tests) {
  return entry.scan?.version === ScriptInspector.VERSION &&
    sameTests(entry.tests, tests);
}

function validScanLimit(value) {
  return Number.isInteger(value) &&
    value >= MIN_SCAN_LIMIT_KIB && value <= MAX_SCAN_LIMIT_KIB;
}

function validSiteSettings(siteProtection, siteAutoAllowedUrls) {
  try {
    return siteProtection && typeof siteProtection === "object" &&
      !Array.isArray(siteProtection) &&
      Object.entries(siteProtection).every(([host, enabled]) =>
        typeof enabled === "boolean" && ScriptPolicy.normalizeDomain(host) === host
      ) &&
      siteAutoAllowedUrls && typeof siteAutoAllowedUrls === "object" &&
      !Array.isArray(siteAutoAllowedUrls) &&
      Object.entries(siteAutoAllowedUrls).every(([host, urls]) =>
        ScriptPolicy.normalizeDomain(host) === host &&
        Array.isArray(urls) && urls.every(url =>
          typeof url === "string" && ScriptPolicy.normalizeScriptUrl(url) === url
        )
      );
  } catch {
    return false;
  }
}

function validSiteUrlMap(siteUrlMap) {
  if (!siteUrlMap || typeof siteUrlMap !== "object" || Array.isArray(siteUrlMap)) {
    return false;
  }
  try {
    return Object.entries(siteUrlMap).every(([host, urls]) =>
      ScriptPolicy.normalizeDomain(host) === host &&
      Array.isArray(urls) && urls.every(url =>
        typeof url === "string" && ScriptPolicy.normalizeScriptUrl(url) === url
      )
    );
  } catch {
    return false;
  }
}

function initiatorHost(value) {
  if (!value) return null;
  try {
    const url = new URL(value);
    if (!["http:","https:"].includes(url.protocol)) return null;
    return ScriptPolicy.normalizeDomain(url.hostname);
  } catch {
    return null;
  }
}

function siteOverrideHost(state, host) {
  if (!host) return null;
  return Object.keys(state.siteProtection)
    .filter(domain => host === domain || host.endsWith(`.${domain}`))
    .sort((first, second) => second.length - first.length)[0] || null;
}

function protectionEnabledForHost(state, host) {
  const overrideHost = siteOverrideHost(state, host);
  return overrideHost ? state.siteProtection[overrideHost] : state.protectionEnabled;
}

function scanLimitBytes(state) {
  return state.scanLimitKiB * 1024;
}

function skippedScan(limitKiB) {
  return {
    verdict:"skipped",
    reason:`Source exceeds the ${limitKiB} KiB scan limit.`,
    stats:null,
    rules:[],
    explanations:[],
  };
}

async function storeObserved(item) {
  observedWriteQueue = observedWriteQueue.then(async () => {
    const state = await getState();
    const observed = state.observed.filter(entry =>
      entry.url !== item.url || entry.tabId !== item.tabId
    );
    observed.unshift(item);
    await api.storage.session.set({observed: observed.slice(0, MAX_OBSERVED)});
  });
  return observedWriteQueue;
}

async function updatePolicy(state) {
  if (state.protectionEnabled) {
    await api.declarativeNetRequest.updateEnabledRulesets({
      enableRulesetIds: ["block_scripts"],
      disableRulesetIds: [],
    });
  }
  const oldRules = await api.declarativeNetRequest.getDynamicRules();
  await api.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: oldRules.map(rule => rule.id),
    addRules: ScriptPolicy.buildRules(state),
  });
  if (!state.protectionEnabled) {
    await api.declarativeNetRequest.updateEnabledRulesets({
      enableRulesetIds: [],
      disableRulesetIds: ["block_scripts"],
    });
  }
}

function initialize() {
  if (!initialization) {
    initialization = (async () => {
      let state = await getState();
      if (typeof state.protectionEnabled !== "boolean" ||
          !Array.isArray(state.allowedUrls) ||
          !Array.isArray(state.autoAllowedUrls) ||
          !Array.isArray(state.blockedUrls)) {
        state = {...DEFAULT_STATE};
        await api.storage.local.set(DEFAULT_STATE);
      }
      if (!validSiteSettings(state.siteProtection, state.siteAutoAllowedUrls) ||
          !validSiteUrlMap(state.siteBlockedUrls)) {
        state.siteProtection = {};
        state.siteAutoAllowedUrls = {};
        state.siteBlockedUrls = {};
        await api.storage.local.set({
          siteProtection:state.siteProtection,
          siteAutoAllowedUrls:state.siteAutoAllowedUrls,
          siteBlockedUrls:state.siteBlockedUrls,
        });
      }
      if (!validScanLimit(state.scanLimitKiB)) {
        state.scanLimitKiB = DEFAULT_STATE.scanLimitKiB;
        await api.storage.local.set({scanLimitKiB:DEFAULT_STATE.scanLimitKiB});
      }
      const savedSettings = await api.storage.local.get({
        securityLevel:null,
        analysisTests:ScriptInspector.DEFAULT_TESTS,
      });
      const securityLevel = ScriptInspector.isSecurityLevel(savedSettings.securityLevel)
        ? savedSettings.securityLevel
        : ScriptInspector.securityLevelForTests(
          ScriptInspector.isValidTests(savedSettings.analysisTests)
            ? savedSettings.analysisTests : ScriptInspector.DEFAULT_TESTS
        ) || DEFAULT_STATE.securityLevel;
      const analysisTests = ScriptInspector.normalizeTests(
        ScriptInspector.SECURITY_LEVELS[securityLevel].tests
      );
      await api.storage.local.set({securityLevel, analysisTests});
      state = {...state, securityLevel, analysisTests};
      const sourceStore = await api.storage.local.get({
        sourceMeta: null,
        sourceCache: [],
      });
      if (sourceStore.sourceMeta === null) {
        await api.storage.local.set({
          sourceMeta: (sourceStore.sourceCache || []).map(({url, scannedAt, source}) => ({
            url, scannedAt, size: source.length,
          })),
        });
      }
      await updatePolicy(state);
    })();
  }
  return initialization;
}

async function setScanResult(url, tabId, scan, scannedAt = Date.now()) {
  const state = await getState();
  const item = state.observed.find(entry =>
    entry.url === url && entry.tabId === tabId
  );
  if (!item) return;
  await storeObserved({...item, scan, scannedAt});
}

async function cacheScanResult(url, scan, source, tests, scanLimitKiB) {
  scanCacheWriteQueue = scanCacheWriteQueue.then(async () => {
    const state = await getState();
    const storedSources = await api.storage.local.get({sourceCache: []});
    let sourceCache = storedSources.sourceCache || [];
    const scanCache = [
      {url, scan, tests, scanLimitKiB, scannedAt: Date.now()},
      ...state.scanCache.filter(entry => entry.url !== url),
    ].slice(0, MAX_SCAN_CACHE);
    sourceCache = sourceCache.filter(entry => entry.url !== url);
    if (typeof source === "string" &&
        new TextEncoder().encode(source).byteLength <= scanLimitKiB * 1024) {
      sourceCache.unshift({url, source, scannedAt: Date.now()});
    }
    let retainedChars = 0;
    sourceCache = sourceCache.filter(entry => {
      if (retainedChars + entry.source.length > MAX_CACHED_SOURCE_CHARS) return false;
      retainedChars += entry.source.length;
      return true;
    });
    await api.storage.local.set({
      scanCache,
      sourceCache,
      sourceMeta: sourceCache.map(({url, scannedAt, source}) => ({
        url, scannedAt, size: source.length,
      })),
    });
  });
  return scanCacheWriteQueue;
}

async function allowNoMatchResult(url, tabId, scan) {
  if (scan.verdict !== "no heuristic match") return;
  const allow = async () => {
    const state = await getState();
    const item = state.observed.find(entry =>
      entry.url === url && entry.tabId === tabId
    );
    const host = item?.initiatorHost;
    if (state.protectionEnabled) {
      if (host && !protectionEnabledForHost(state, host)) return;
      if (state.blockedUrls.includes(url) || state.autoAllowedUrls.includes(url)) return;
      const autoAllowedUrls = [...state.autoAllowedUrls, url];
      if (autoAllowedUrls.length > ScriptPolicy.MAX_ALLOWED_URLS) {
        throw new Error("Automatic no-match allowlist is full");
      }
      await updatePolicy({...state, autoAllowedUrls});
      await api.storage.local.set({autoAllowedUrls});
      return;
    }
    const siteHost = siteOverrideHost(state, host);
    if (!siteHost || !protectionEnabledForHost(state, host)) return;
    const siteAutoAllowedUrls = {...state.siteAutoAllowedUrls};
    const siteUrls = siteAutoAllowedUrls[siteHost] || [];
    if (siteUrls.includes(url) || state.siteBlockedUrls[siteHost]?.includes(url)) return;
    siteAutoAllowedUrls[siteHost] = [...siteUrls, url];
    if (siteAutoAllowedUrls[siteHost].length > ScriptPolicy.MAX_ALLOWED_URLS) {
      throw new Error(`Automatic no-match allowlist is full for ${siteHost}`);
    }
    await updatePolicy({...state, siteAutoAllowedUrls});
    await api.storage.local.set({siteAutoAllowedUrls});
  };
  noMatchAllowQueue = noMatchAllowQueue.then(allow, allow);
  return noMatchAllowQueue;
}

async function applyScanResult(url, tabId, scan, scannedAt) {
  await setScanResult(url, tabId, scan, scannedAt);
  try {
    await allowNoMatchResult(url, tabId, scan);
    return scan;
  } catch (error) {
    console.error(`Could not auto-allow script with no heuristic match ${url}`, error);
    const withAllowError = {...scan, allowError: error.message};
    await setScanResult(url, tabId, withAllowError, scannedAt);
    return withAllowError;
  }
}

async function fetchAndAnalyze(normalized, tests, state) {
  if (!normalized.startsWith("https://")) {
    return {
      scan: {
        verdict: "insecure",
        reason: "HTTP scripts are unencrypted and are never auto-approved.",
        stats: null,
        rules: [],
        explanations: [],
      },
      source: null,
    };
  }

  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10_000);
    try {
      const response = await fetch(normalized, {
        credentials: "omit",
        cache: "no-store",
        redirect: "follow",
        signal: controller.signal,
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const contentType = response.headers.get("content-type") || "";
      const mediaType = contentType.split(";", 1)[0].trim();
      if (!/^(?:application|text)\/(?:x-)?(?:java|ecma)script$|^text\/plain$/i
        .test(mediaType)) {
        throw new Error(`Unexpected content type: ${contentType || "missing"}`);
      }
      const maxSize = scanLimitBytes(state);
      if (Number(response.headers.get("content-length")) > maxSize) {
        return {scan:skippedScan(state.scanLimitKiB), source:null};
      }

      const reader = response.body?.getReader();
      let source;
      if (!reader) {
        source = await response.text();
        if (new TextEncoder().encode(source).byteLength > maxSize) {
          return {scan:skippedScan(state.scanLimitKiB), source:null};
        }
      } else {
        const chunks = [];
        let total = 0;
        for (;;) {
          const {done, value} = await reader.read();
          if (done) break;
          total += value.byteLength;
          if (total > maxSize) {
            await reader.cancel();
            return {scan:skippedScan(state.scanLimitKiB), source:null};
          }
          chunks.push(value);
        }
        const bytes = new Uint8Array(total);
        let offset = 0;
        for (const chunk of chunks) {
          bytes.set(chunk, offset);
          offset += chunk.byteLength;
        }
        source = new TextDecoder().decode(bytes);
      }
      const scan = ScriptInspector.analyze(source, {tests, maxSize});
      if (globalThis.crypto?.subtle) {
        const digest = await globalThis.crypto.subtle.digest(
          "SHA-256", new TextEncoder().encode(source)
        );
        scan.sha256 = [...new Uint8Array(digest)]
          .map(byte => byte.toString(16).padStart(2, "0")).join("");
      }
      if (response.url) {
        scan.finalUrl = response.url;
        if (new URL(response.url).protocol !== "https:") {
          scan.verdict = "error";
          scan.reason = "The final redirect URL is not HTTPS.";
        }
      }
      return {scan, source};
    } finally {
      clearTimeout(timeout);
    }
  } catch (error) {
    return {
      scan: {
        verdict: "error",
        reason: error.message,
        stats: null,
        rules: [],
        explanations: [],
      },
      source: null,
    };
  }
}

async function scanScript(url, tabId) {
  const normalized = ScriptPolicy.normalizeScriptUrl(url);
  const state = await getState();
  const tests = ScriptInspector.normalizeTests(
    ScriptInspector.SECURITY_LEVELS[state.securityLevel].tests
  );
  const cached = state.scanCache.find(entry => entry.url === normalized &&
    entry.scanLimitKiB === state.scanLimitKiB && reusableScan(entry, tests));
  if (cached) {
    return applyScanResult(normalized, tabId, cached.scan, cached.scannedAt);
  }

  const scanKey = `${normalized}\n${tests.join(",")}\n${state.scanLimitKiB}`;
  if (inFlightScans.has(scanKey)) {
    const {scan} = await inFlightScans.get(scanKey);
    return applyScanResult(normalized, tabId, scan);
  }

  const pending = fetchAndAnalyze(normalized, tests, state);
  inFlightScans.set(scanKey, pending);
  try {
    await setScanResult(normalized, tabId, {
      verdict: "scanning",
      stats: null,
      rules: [],
      explanations: [],
    });
    const {scan, source} = await pending;
    await cacheScanResult(normalized, scan, source, tests, state.scanLimitKiB);
    return applyScanResult(normalized, tabId, scan);
  } finally {
    inFlightScans.delete(scanKey);
  }
}

function recordScript(url, tabId, initiator) {
  observeQueue = observeQueue.then(async () => {
    const normalized = ScriptPolicy.normalizeScriptUrl(url);
    const state = await getState();
    const host = initiatorHost(initiator);
    const shouldScan = protectionEnabledForHost(state, host);
    const existing = state.observed.find(item =>
      item.url === normalized && item.tabId === tabId
    );
    if (existing) {
      if (!existing.initiatorHost && host) {
        await storeObserved({...existing, initiatorHost:host});
      }
      if (shouldScan && existing.scan?.verdict === "not-scanned") {
        void scanScript(normalized, tabId);
      }
      return existing;
    }
    const cached = state.scanCache.find(entry => entry.url === normalized &&
      entry.scanLimitKiB === state.scanLimitKiB &&
      reusableScan(entry, state.analysisTests));
    const item = {
      url: normalized,
      tabId,
      ...(host ? {initiatorHost:host} : {}),
      firstSeen: Date.now(),
      scan: cached?.scan || (shouldScan
        ? normalized.startsWith("https://")
          ? {verdict: "scanning"}
          : {
            verdict: "insecure",
            reason: "HTTP scripts are unencrypted and are never auto-approved.",
            stats: null,
            rules: [],
            explanations: [],
          }
        : {verdict: "not-scanned", stats: null, rules: [], explanations: []}),
      ...(cached ? {scannedAt: cached.scannedAt} : {}),
    };
    await storeObserved(item);
    if (shouldScan && normalized.startsWith("https://") && !cached) {
      void scanScript(normalized, tabId);
    } else if (shouldScan && cached) {
      await applyScanResult(normalized, tabId, cached.scan, cached.scannedAt);
    }
    return item;
  }).catch(error => console.error("Could not record script request", error));
  return observeQueue;
}

async function scanObserved(tabId) {
  const state = await getState();
  const cached = state.observed.filter(item =>
    item.tabId === tabId &&
    protectionEnabledForHost(state, item.initiatorHost) &&
    item.url.startsWith("https://") &&
    state.scanCache.some(entry => entry.url === item.url &&
      entry.scanLimitKiB === state.scanLimitKiB &&
      reusableScan(entry, state.analysisTests))
  );
  await Promise.all(cached.map(item => {
    const result = state.scanCache.find(entry => item.url === entry.url &&
      entry.scanLimitKiB === state.scanLimitKiB &&
      reusableScan(entry, state.analysisTests));
    return applyScanResult(item.url, tabId, result.scan, result.scannedAt);
  }));
  const scripts = state.observed.filter(item =>
    item.tabId === tabId &&
    protectionEnabledForHost(state, item.initiatorHost) &&
    item.url.startsWith("https://") &&
    (item.scan?.verdict === "not-scanned" || !item.scan) &&
    !state.scanCache.some(entry => entry.url === item.url &&
      entry.scanLimitKiB === state.scanLimitKiB &&
      reusableScan(entry, state.analysisTests))
  );
  return Promise.all(scripts.map(item => scanScript(item.url, tabId)));
}

api.runtime.onInstalled.addListener(() =>
  initialize().catch(error => console.error("Could not initialize script policy", error))
);
api.runtime.onStartup?.addListener(() =>
  initialize().catch(error => console.error("Could not restore script policy", error))
);

api.webRequest.onBeforeRequest.addListener(
  details => {
    if (details.tabId < 0) return;
    if (details.type === "main_frame") {
      observeQueue = observeQueue.then(async () => {
        const {observed} = await getState();
        await api.storage.session.set({
          observed: observed.filter(item => item.tabId !== details.tabId),
        });
      }).catch(error => console.error("Could not clear previous page findings", error));
      return;
    }
    if (details.type === "script") {
      return recordScript(details.url, details.tabId, details.initiator || details.documentUrl);
    }
  },
  {urls: ["<all_urls>"], types: ["main_frame", "script"]}
);

api.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const respond = async () => {
    if (sender.id !== api.runtime.id) throw new Error("Untrusted extension message");
    await initialize();
    const state = await getState();
    switch (message?.type) {
      case "getState":
        {
          const siteHost = message.siteHost
            ? ScriptPolicy.normalizeDomain(message.siteHost) : null;
        return {
          protectionEnabled: state.protectionEnabled,
          protectionEnabledOnSite: protectionEnabledForHost(state, siteHost),
          siteOverrideHost: siteOverrideHost(state, siteHost),
          siteHost,
          siteProtection: state.siteProtection,
          siteAutoAllowedUrls: state.siteAutoAllowedUrls,
          siteBlockedUrls: state.siteBlockedUrls,
          securityLevel: state.securityLevel,
          scanLimitKiB: state.scanLimitKiB,
          allowedUrls: state.allowedUrls,
          autoAllowedUrls: state.autoAllowedUrls,
          blockedUrls: state.blockedUrls,
          sourceUrls: state.sourceMeta.map(entry => entry.url),
          analysisTests: state.analysisTests,
          observed: state.observed.filter(item => item.tabId === message.tabId),
        };
        }
      case "getSource": {
        const url = ScriptPolicy.normalizeScriptUrl(message.url);
        if (!state.observed.some(item =>
          item.url === url && item.tabId === message.tabId
        )) {
          throw new Error("This script URL was not observed on the current page");
        }
        const storedSources = await api.storage.local.get({sourceCache: []});
        const source = (storedSources.sourceCache || [])
          .find(entry => entry.url === url)?.source;
        if (typeof source !== "string") {
          throw new Error("Source is no longer available in the bounded cache");
        }
        return {source};
      }
      case "setProtection": {
        if (typeof message.enabled !== "boolean") {
          throw new Error("Protection state must be enabled or disabled");
        }
        const nextState = {...state, protectionEnabled: message.enabled};
        await updatePolicy(nextState);
        await api.storage.local.set({protectionEnabled: message.enabled});
        await scanObserved(message.tabId);
        return {protectionEnabled: message.enabled};
      }
      case "setSiteProtection": {
        const host = ScriptPolicy.normalizeDomain(message.siteHost);
        if (message.enabled !== null && typeof message.enabled !== "boolean") {
          throw new Error("Site protection state must be enabled, disabled, or inherited");
        }
        const siteProtection = {...state.siteProtection};
        if (message.enabled === null) delete siteProtection[host];
        else siteProtection[host] = message.enabled;
        const nextState = {...state, siteProtection};
        await updatePolicy(nextState);
        await api.storage.local.set({siteProtection});
        await scanObserved(message.tabId);
        return {
          protectionEnabledOnSite:protectionEnabledForHost(nextState, host),
          siteProtection,
        };
      }
      case "allowExact": {
        const url = ScriptPolicy.normalizeScriptUrl(message.url);
        if (!state.observed.some(item =>
          item.url === url && item.tabId === message.tabId
        )) {
          throw new Error("This script URL was not observed on the current page");
        }
        if (!state.protectionEnabled) {
          const currentHost = ScriptPolicy.normalizeDomain(message.siteHost);
          const host = siteOverrideHost(state, currentHost);
          if (!host || !protectionEnabledForHost(state, currentHost)) {
            throw new Error("Site protection must be enabled to allow a site-scoped URL");
          }
          const siteAutoAllowedUrls = {...state.siteAutoAllowedUrls};
          siteAutoAllowedUrls[host] = [...new Set([...(siteAutoAllowedUrls[host] || []), url])];
          const siteBlockedUrls = {...state.siteBlockedUrls};
          siteBlockedUrls[host] = (siteBlockedUrls[host] || []).filter(item => item !== url);
          await updatePolicy({...state, siteAutoAllowedUrls, siteBlockedUrls});
          await api.storage.local.set({siteAutoAllowedUrls, siteBlockedUrls});
          return {siteAutoAllowedUrls, siteBlockedUrls};
        }
        const allowedUrls = [...new Set([...state.allowedUrls, url])];
        if (allowedUrls.length > ScriptPolicy.MAX_ALLOWED_URLS) {
          throw new Error("The exact-URL allowlist is full");
        }
        const blockedUrls = state.blockedUrls.filter(item => item !== url);
        await updatePolicy({...state, allowedUrls, blockedUrls});
        await api.storage.local.set({allowedUrls, blockedUrls});
        return {allowedUrls};
      }
      case "revokeExact": {
        const url = ScriptPolicy.normalizeScriptUrl(message.url);
        if (!state.protectionEnabled) {
          const currentHost = ScriptPolicy.normalizeDomain(message.siteHost);
          const host = siteOverrideHost(state, currentHost);
          if (!host || !protectionEnabledForHost(state, currentHost)) {
            throw new Error("Site protection must be enabled to block a site-scoped URL");
          }
          const siteAutoAllowedUrls = {...state.siteAutoAllowedUrls};
          siteAutoAllowedUrls[host] = (siteAutoAllowedUrls[host] || [])
            .filter(item => item !== url);
          const siteBlockedUrls = {...state.siteBlockedUrls};
          siteBlockedUrls[host] = [...new Set([...(siteBlockedUrls[host] || []), url])];
          await updatePolicy({...state, siteAutoAllowedUrls, siteBlockedUrls});
          await api.storage.local.set({siteAutoAllowedUrls, siteBlockedUrls});
          return {siteAutoAllowedUrls, siteBlockedUrls};
        }
        const allowedUrls = state.allowedUrls.filter(item => item !== url);
        const autoAllowedUrls = state.autoAllowedUrls.filter(item => item !== url);
        const blockedUrls = [...new Set([...state.blockedUrls, url])];
        if (blockedUrls.length > ScriptPolicy.MAX_ALLOWED_URLS) {
          throw new Error("The exact-URL blocklist is full");
        }
        await updatePolicy({...state, allowedUrls, autoAllowedUrls, blockedUrls});
        await api.storage.local.set({allowedUrls, autoAllowedUrls, blockedUrls});
        return {allowedUrls, autoAllowedUrls, blockedUrls};
      }
      case "scan": {
        const url = ScriptPolicy.normalizeScriptUrl(message.url);
        if (!state.observed.some(item =>
          item.url === url && item.tabId === message.tabId
        )) {
          throw new Error("This script URL was not observed on the current page");
        }
        const scan = await scanScript(url, message.tabId);
        return scan;
      }
      case "setSecurityLevel": {
        const securityLevel = message.level;
        if (!ScriptInspector.isSecurityLevel(securityLevel)) {
          throw new Error("Unknown security level");
        }
        const profile = ScriptInspector.SECURITY_LEVELS[securityLevel];
        const analysisTests = ScriptInspector.normalizeTests(profile.tests);
        await api.storage.local.set({securityLevel, analysisTests});
        const scripts = new Map();
        for (const item of state.observed) {
          if (item.url.startsWith("https://")) scripts.set(`${item.url}\n${item.tabId}`, item);
        }
        await Promise.all([...scripts.values()].map(item => scanScript(item.url, item.tabId)));
        return {securityLevel, analysisTests};
      }
      case "setScanLimit": {
        if (!validScanLimit(message.scanLimitKiB)) {
          throw new Error(
            `Scan limit must be a whole number from ${MIN_SCAN_LIMIT_KIB} to ${MAX_SCAN_LIMIT_KIB} KiB`
          );
        }
        await api.storage.local.set({scanLimitKiB:message.scanLimitKiB});
        const scripts = new Map();
        for (const item of state.observed) {
          if (item.url.startsWith("https://")) scripts.set(`${item.url}\n${item.tabId}`, item);
        }
        await Promise.all([...scripts.values()].map(item => scanScript(item.url, item.tabId)));
        return {scanLimitKiB:message.scanLimitKiB};
      }
      default:
        throw new Error("Unknown extension request");
    }
  };

  respond().then(
    result => sendResponse({ok: true, result}),
    error => {
      console.error("Script Inspector request failed", error);
      sendResponse({ok: false, error: error.message});
    }
  );
  return true;
});
