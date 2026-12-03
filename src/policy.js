"use strict";

globalThis.ScriptPolicy = (() => {
  const MAX_ALLOWED_URLS = 2000;
  const MAX_DYNAMIC_RULES = 5000;
  const FIRST_BLOCK_RULE_ID = 5002;
  const FIRST_ALLOW_RULE_ID = 2;
  const FIRST_SITE_RULE_ID = 10002;
  const MAX_SITE_OVERRIDES = 1000;

  function normalizeScriptUrl(value) {
    const url = new URL(value);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) {
      throw new Error("Only credential-free HTTP(S) script URLs can be allowed");
    }
    url.hostname = url.hostname.toLowerCase();
    url.hash = "";
    return url.href;
  }

  function exactUrlRegex(value) {
    const url = normalizeScriptUrl(value);
    return `^${url.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`;
  }

  function urlFilter(value) {
    const url = normalizeScriptUrl(value);
    if (/[\n\r\t]/.test(url)) throw new Error("Invalid URL filter");
    return `|${url}|`;
  }

  function normalizeDomain(value) {
    const host = String(value).trim().replace(/^\*\./, "").toLowerCase();
    if (!host || host.includes("/") || host.includes("*") || host.includes("@")) {
      throw new Error("Only a valid domain name can be used");
    }
    const parsed = new URL(`https://${host}`);
    if (parsed.hostname.toLowerCase() !== host || parsed.port || parsed.pathname !== "/") {
      throw new Error("Only a valid domain name can be used");
    }
    return parsed.hostname.toLowerCase();
  }

  function exactUrlCondition(url) {
    if (/[|*^]/.test(url)) {
      return {
        regexFilter: exactUrlRegex(url),
        isUrlFilterCaseSensitive: true,
        resourceTypes: ["script"],
      };
    }
    return {
      urlFilter: urlFilter(url),
      isUrlFilterCaseSensitive: true,
      resourceTypes: ["script"],
    };
  }

  function buildRules({
    protectionEnabled = true,
    allowedUrls = [],
    autoAllowedUrls = [],
    blockedUrls = [],
    siteProtection = {},
    siteAutoAllowedUrls = {},
    siteBlockedUrls = {},
  }) {
    if (!siteProtection || typeof siteProtection !== "object" || Array.isArray(siteProtection)) {
      throw new Error("siteProtection must be a hostname-to-boolean map");
    }
    const siteOverrides = Object.entries(siteProtection)
      .map(([host, enabled]) => [normalizeDomain(host), enabled])
      .filter(([, enabled]) => typeof enabled === "boolean");
    if (siteOverrides.length !== Object.keys(siteProtection).length ||
        siteOverrides.length > MAX_SITE_OVERRIDES) {
      throw new Error(`At most ${MAX_SITE_OVERRIDES} valid site protection overrides are supported`);
    }
    if (!siteAutoAllowedUrls || typeof siteAutoAllowedUrls !== "object" ||
        Array.isArray(siteAutoAllowedUrls)) {
      throw new Error("siteAutoAllowedUrls must be a hostname-to-URLs map");
    }
    const scopedAllows = Object.entries(siteAutoAllowedUrls).flatMap(([host, urls]) => {
      const domain = normalizeDomain(host);
      if (!Array.isArray(urls) || urls.some(url => typeof url !== "string")) {
        throw new Error(`Invalid site-scoped allowlist for ${domain}`);
      }
      if (siteProtection[domain] !== true) return [];
      return [...new Set(urls.map(normalizeScriptUrl))].map(url => [domain, url]);
    });
    if (Object.keys(siteAutoAllowedUrls).length > MAX_SITE_OVERRIDES) {
      throw new Error(`At most ${MAX_SITE_OVERRIDES} sites can have scoped allowlists`);
    }
    if (!siteBlockedUrls || typeof siteBlockedUrls !== "object" || Array.isArray(siteBlockedUrls)) {
      throw new Error("siteBlockedUrls must be a hostname-to-URLs map");
    }
    const scopedBlocks = Object.entries(siteBlockedUrls).flatMap(([host, urls]) => {
      const domain = normalizeDomain(host);
      if (!Array.isArray(urls) || urls.some(url => typeof url !== "string")) {
        throw new Error(`Invalid site-scoped blocklist for ${domain}`);
      }
      if (siteProtection[domain] !== true) return [];
      return [...new Set(urls.map(normalizeScriptUrl))].map(url => [domain, url]);
    });
    if (Object.keys(siteBlockedUrls).length > MAX_SITE_OVERRIDES) {
      throw new Error(`At most ${MAX_SITE_OVERRIDES} sites can have scoped blocklists`);
    }
    if (!protectionEnabled) {
      const siteRules = siteOverrides.flatMap(([host, enabled], index) => {
        const ancestors = siteOverrides.filter(([domain]) =>
          host !== domain && host.endsWith(`.${domain}`)
        );
        const hasEnabledAncestor = ancestors.some(([, value]) => value);
        const hasDisabledAncestor = ancestors.some(([, value]) => !value);
        if (enabled) {
          return [{
            id:FIRST_SITE_RULE_ID + index,
            priority:hasDisabledAncestor ? 3 : 1,
            action:{type:"block"},
            condition:{initiatorDomains:[host],resourceTypes:["script"]},
          }];
        }
        return hasEnabledAncestor ? [{
          id:FIRST_SITE_RULE_ID + index,
          priority:2,
          action:{type:"allow"},
          condition:{initiatorDomains:[host],resourceTypes:["script"]},
        }] : [];
      })
        .concat(scopedAllows.map(([host, url], index) => ({
          id:12002 + index,
          priority:2,
          action:{type:"allow"},
          condition:{
            ...exactUrlCondition(url),
            initiatorDomains:[host],
          },
        })))
        .concat(scopedBlocks.map(([host, url], index) => ({
          id:16002 + index,
          priority:3,
          action:{type:"block"},
          condition:{
            ...exactUrlCondition(url),
            initiatorDomains:[host],
          },
        })));
      if (siteRules.length > MAX_DYNAMIC_RULES) {
        throw new Error(`At most ${MAX_DYNAMIC_RULES} dynamic policy rules are supported`);
      }
      return siteRules;
    }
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
    const rules = [
      ...allowed.map((url, index) => ({
      id: FIRST_ALLOW_RULE_ID + index,
      priority: 2,
      action: {type: "allow"},
      condition: exactUrlCondition(url),
      })),
      ...[...denied].map((url, index) => ({
        id: FIRST_BLOCK_RULE_ID + index,
        priority: 3,
        action: {type: "block"},
        condition: exactUrlCondition(url),
      })),
      ...siteOverrides.flatMap(([host, enabled], index) => {
        const ancestors = siteOverrides.filter(([domain]) =>
          host !== domain && host.endsWith(`.${domain}`)
        );
        const hasDisabledAncestor = ancestors.some(([, value]) => !value);
        if (!enabled) {
          return [{
            id:FIRST_SITE_RULE_ID + index,
            priority:2,
            action:{type:"allow"},
            condition:{initiatorDomains:[host],resourceTypes:["script"]},
          }];
        }
        return hasDisabledAncestor ? [{
          id:FIRST_SITE_RULE_ID + index,
          priority:3,
          action:{type:"block"},
          condition:{initiatorDomains:[host],resourceTypes:["script"]},
        }] : [];
      }),
      ...scopedAllows.map(([host, url], index) => ({
        id:12002 + index,
        priority:2,
        action:{type:"allow"},
        condition:{
          ...exactUrlCondition(url),
          initiatorDomains:[host],
        },
      })),
      ...scopedBlocks.map(([host, url], index) => ({
        id:16002 + index,
        priority:3,
        action:{type:"block"},
        condition:{
          ...exactUrlCondition(url),
          initiatorDomains:[host],
        },
      })),
    ];
    if (rules.length > MAX_DYNAMIC_RULES) {
      throw new Error(`At most ${MAX_DYNAMIC_RULES} dynamic policy rules are supported`);
    }
    return rules;
  }

  return {
    MAX_ALLOWED_URLS,
    MAX_DYNAMIC_RULES,
    FIRST_ALLOW_RULE_ID,
    FIRST_BLOCK_RULE_ID,
    FIRST_SITE_RULE_ID,
    MAX_SITE_OVERRIDES,
    normalizeScriptUrl,
    exactUrlRegex,
    urlFilter,
    normalizeDomain,
    exactUrlCondition,
    buildRules,
  };
})();
