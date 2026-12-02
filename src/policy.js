"use strict";

globalThis.ScriptPolicy = (() => {
  const MAX_ALLOWED_URLS = 5000;
  const MAX_DYNAMIC_RULES = 5000;
  const FIRST_BLOCK_RULE_ID = 5002;
  const FIRST_ALLOW_RULE_ID = 2;

  function normalizeScriptUrl(value) {
    const url = new URL(value);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) {
      throw new Error("Only credential-free HTTP(S) script URLs can be allowed");
    }
    url.hash = "";
    return url.href;
  }

  function exactUrlRegex(value) {
    const url = normalizeScriptUrl(value);
    return `^${url.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`;
  }

  function buildRules({allowedUrls = [], autoAllowedUrls = [], blockedUrls = []}) {
    for (const [label, urls] of Object.entries({allowedUrls, autoAllowedUrls, blockedUrls})) {
      if (!Array.isArray(urls) || urls.length > MAX_ALLOWED_URLS) {
        throw new Error(`${label} must contain at most ${MAX_ALLOWED_URLS} URLs`);
      }
    }
    const denied = new Set(blockedUrls.map(normalizeScriptUrl));
    const allowed = [...new Set([...allowedUrls, ...autoAllowedUrls]
      .map(normalizeScriptUrl))].filter(url => !denied.has(url));
    if (allowed.length + denied.size > MAX_DYNAMIC_RULES) {
      throw new Error(`At most ${MAX_DYNAMIC_RULES} dynamic policy rules are supported`);
    }
    return [
      ...allowed.map((url, index) => ({
      id: FIRST_ALLOW_RULE_ID + index,
      priority: 2,
      action: {type: "allow"},
      condition: {
        regexFilter: exactUrlRegex(url),
        isUrlFilterCaseSensitive: true,
        resourceTypes: ["script"],
      },
      })),
      ...[...denied].map((url, index) => ({
        id: FIRST_BLOCK_RULE_ID + index,
        priority: 3,
        action: {type: "block"},
        condition: {
          regexFilter: exactUrlRegex(url),
          isUrlFilterCaseSensitive: true,
          resourceTypes: ["script"],
        },
      })),
    ];
  }

  return {
    MAX_ALLOWED_URLS,
    MAX_DYNAMIC_RULES,
    FIRST_ALLOW_RULE_ID,
    FIRST_BLOCK_RULE_ID,
    normalizeScriptUrl,
    exactUrlRegex,
    buildRules,
  };
})();
