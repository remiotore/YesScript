"use strict";

const api = globalThis.browser || globalThis.chrome;
const DEFAULT_STATE = {
  protectionEnabled: true,
  allowedUrls: [],
  autoAllowedUrls: [],
  blockedUrls: [],
};
const MAX_OBSERVED = 300;
const MAX_SCAN_CACHE = 300;
const MAX_SCRIPT_SIZE = 512 * 1024;
const MAX_CACHED_SOURCE_CHARS = 1_500_000;
let observeQueue = Promise.resolve();
let observedWriteQueue = Promise.resolve();
let scanCacheWriteQueue = Promise.resolve();
let cleanAllowQueue = Promise.resolve();
let initialization;
const inFlightScans = new Map();

async function getState() {
  const [stored, session] = await Promise.all([
    api.storage.local.get({...DEFAULT_STATE, scanCache: [], sourceCache: []}),
    api.storage.session.get({observed: []}),
  ]);
  return {
    ...DEFAULT_STATE,
    ...stored,
    scanCache: stored.scanCache || [],
    sourceCache: stored.sourceCache || [],
    observed: session.observed || [],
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
    addRules: state.protectionEnabled ? ScriptPolicy.buildRules(state) : [],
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

async function cacheScanResult(url, scan, source) {
  scanCacheWriteQueue = scanCacheWriteQueue.then(async () => {
    const state = await getState();
    const scanCache = [
      {url, scan, scannedAt: Date.now()},
      ...state.scanCache.filter(entry => entry.url !== url),
    ].slice(0, MAX_SCAN_CACHE);
    let sourceCache = state.sourceCache.filter(entry => entry.url !== url);
    if (typeof source === "string" && source.length <= MAX_SCRIPT_SIZE) {
      sourceCache.unshift({url, source, scannedAt: Date.now()});
    }
    let retainedChars = 0;
    sourceCache = sourceCache.filter(entry => {
      if (retainedChars + entry.source.length > MAX_CACHED_SOURCE_CHARS) return false;
      retainedChars += entry.source.length;
      return true;
    });
    await api.storage.local.set({scanCache, sourceCache});
  });
  return scanCacheWriteQueue;
}

async function allowCleanResult(url, scan) {
  if (scan.verdict !== "no heuristic match") return;
  const allow = async () => {
    const state = await getState();
    if (!state.protectionEnabled || state.blockedUrls.includes(url) ||
        state.autoAllowedUrls.includes(url)) return;
    const autoAllowedUrls = [...state.autoAllowedUrls, url];
    if (autoAllowedUrls.length > ScriptPolicy.MAX_ALLOWED_URLS) {
      throw new Error("Automatic clean-script allowlist is full");
    }
    await updatePolicy({...state, autoAllowedUrls});
    await api.storage.local.set({autoAllowedUrls});
  };
  cleanAllowQueue = cleanAllowQueue.then(allow, allow);
  return cleanAllowQueue;
}

async function applyScanResult(url, tabId, scan, scannedAt) {
  await setScanResult(url, tabId, scan, scannedAt);
  try {
    await allowCleanResult(url, scan);
    return scan;
  } catch (error) {
    console.error(`Could not auto-allow clean script ${url}`, error);
    const withAllowError = {...scan, allowError: error.message};
    await setScanResult(url, tabId, withAllowError, scannedAt);
    return withAllowError;
  }
}

async function fetchAndAnalyze(normalized) {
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
    const response = await fetch(normalized, {
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    if (Number(response.headers.get("content-length")) > MAX_SCRIPT_SIZE) {
      return {
        scan: {
          verdict: "skipped",
          reason: "Source exceeds the 512 KiB scan limit.",
          stats: null,
          rules: [],
          explanations: [],
        },
        source: null,
      };
    }

    const reader = response.body?.getReader();
    let source;
    if (!reader) {
      source = await response.text();
      if (source.length > MAX_SCRIPT_SIZE) {
        return {
          scan: {
            verdict: "skipped",
            reason: "Source exceeds the 512 KiB scan limit.",
            stats: null,
            rules: [],
            explanations: [],
          },
          source: null,
        };
      }
    } else {
      const chunks = [];
      let total = 0;
      for (;;) {
        const {done, value} = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_SCRIPT_SIZE) {
          await reader.cancel();
          return {
            scan: {
              verdict: "skipped",
              reason: "Source exceeds the 512 KiB scan limit.",
              stats: null,
              rules: [],
              explanations: [],
            },
            source: null,
          };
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
    return {scan: ScriptInspector.analyze(source), source};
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
  const cached = state.scanCache.find(entry => entry.url === normalized);
  if (cached) {
    return applyScanResult(normalized, tabId, cached.scan, cached.scannedAt);
  }

  if (inFlightScans.has(normalized)) {
    const {scan} = await inFlightScans.get(normalized);
    return applyScanResult(normalized, tabId, scan);
  }

  const pending = fetchAndAnalyze(normalized);
  inFlightScans.set(normalized, pending);
  try {
    await setScanResult(normalized, tabId, {
      verdict: "scanning",
      stats: null,
      rules: [],
      explanations: [],
    });
    const {scan, source} = await pending;
    await cacheScanResult(normalized, scan, source);
    return applyScanResult(normalized, tabId, scan);
  } finally {
    inFlightScans.delete(normalized);
  }
}

function recordScript(url, tabId) {
  observeQueue = observeQueue.then(async () => {
    const normalized = ScriptPolicy.normalizeScriptUrl(url);
    const state = await getState();
    const existing = state.observed.find(item =>
      item.url === normalized && item.tabId === tabId
    );
    if (existing) return existing;
    const cached = state.scanCache.find(entry => entry.url === normalized);
    const item = {
      url: normalized,
      tabId,
      firstSeen: Date.now(),
      scan: cached?.scan || (state.protectionEnabled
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
    if (state.protectionEnabled && normalized.startsWith("https://") && !cached) {
      void scanScript(normalized, tabId);
    } else if (state.protectionEnabled && cached) {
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
    item.url.startsWith("https://") &&
    state.scanCache.some(entry => entry.url === item.url)
  );
  await Promise.all(cached.map(item => {
    const result = state.scanCache.find(entry => entry.url === item.url);
    return applyScanResult(item.url, tabId, result.scan, result.scannedAt);
  }));
  const scripts = state.observed.filter(item =>
    item.tabId === tabId &&
    item.url.startsWith("https://") &&
    item.scan?.verdict === "not-scanned" &&
    !state.scanCache.some(entry => entry.url === item.url)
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
    if (details.type === "script") return recordScript(details.url, details.tabId);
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
        return {
          protectionEnabled: state.protectionEnabled,
          allowedUrls: state.allowedUrls,
          autoAllowedUrls: state.autoAllowedUrls,
          blockedUrls: state.blockedUrls,
          sourceUrls: state.sourceCache.map(entry => entry.url),
          observed: state.observed.filter(item => item.tabId === message.tabId),
        };
      case "getSource": {
        const url = ScriptPolicy.normalizeScriptUrl(message.url);
        if (!state.observed.some(item =>
          item.url === url && item.tabId === message.tabId
        )) {
          throw new Error("This script URL was not observed on the current page");
        }
        const source = state.sourceCache.find(entry => entry.url === url)?.source;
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
        if (message.enabled) await scanObserved(message.tabId);
        return {protectionEnabled: message.enabled};
      }
      case "allowExact": {
        const url = ScriptPolicy.normalizeScriptUrl(message.url);
        if (!state.observed.some(item =>
          item.url === url && item.tabId === message.tabId
        )) {
          throw new Error("This script URL was not observed on the current page");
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
