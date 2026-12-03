"use strict";

const api = globalThis.browser || globalThis.chrome;
const table = document.querySelector("#scripts");
const tableWrap = document.querySelector(".table-wrap");
const status = document.querySelector("#status");
const protectionMode = document.querySelector("#protection-mode");
const siteProtectionMode = document.querySelector("#site-protection-mode");
const siteProtectionLabel = document.querySelector("#site-protection-label");
const siteInherit = document.querySelector("#site-inherit");
const siteModeDescription = document.querySelector("#site-mode-description");
const reloadPage = document.querySelector("#reload-page");
const securityLevelOptions = [...document.querySelectorAll('input[name="security-level"]')];
const securityLevelStatus = document.querySelector("#security-level-status");
const popupTitle = document.querySelector("#popup-title");
const scanLimitForm = document.querySelector("#scan-limit-form");
const scanLimitInput = document.querySelector("#scan-limit-kib");
const chart = document.querySelector("#signal-chart");
const previousFinding = document.querySelector("#previous-finding");
const nextFinding = document.querySelector("#next-finding");
const findingPosition = document.querySelector("#finding-position");
const codeDialog = document.querySelector("#code-dialog");
const codeDialogTitle = document.querySelector("#code-dialog-title");
const codeDialogUrl = document.querySelector("#code-dialog-url");
const closeCodeDialog = document.querySelector("#close-code-dialog");
const toggleCodeFormat = document.querySelector("#toggle-code-format");
const fullScriptCode = document.querySelector("#full-script-code");
let activeTabId;
let activeSiteHost;
const openScriptDetails = new Set();
let findingItems = [];
let selectedFindingUrl;
let findingRows = new Map();
const sourceViews = new Map();
const sourceLoading = new Set();
const sourcePromises = new Map();
let activeCodeUrl;
let scanLimitDirty = false;

const JS_QUIPS = [
  "Roll back to simple JS. The script has suffered enough.",
  "One tiny script, seven build steps, and a regex with its own postcode.",
  "Modern JavaScript: a framework wearing a script tag as a disguise.",
  "This used to fit in one <script> tag. We should talk.",
  "Somewhere under this bundle, a simple function is asking to be set free.",
  "JavaScript: now with extra layers between you and hello world.",
  "Why is this regex wearing an entire toolchain?",
  "The bundle has more transformations than the code has ideas.",
  "A humble script went in. A syntax lasagna came out.",
  "Maybe the real source map was the build tools we met along the way.",
];
const selectedQuip = JS_QUIPS[Math.floor(Math.random() * JS_QUIPS.length)];
const quip = document.createElement("span");
quip.className = "title-quip";
quip.textContent = ` - ${selectedQuip}`;
quip.setAttribute("aria-label", selectedQuip);
popupTitle.appendChild(quip);

async function request(message) {
  const response = await api.runtime.sendMessage(message);
  if (!response?.ok) throw new Error(response?.error || "Extension request failed");
  return response.result;
}

function cell(row, value, title = "") {
  const td = document.createElement("td");
  td.textContent = value;
  if (title) td.title = title;
  row.appendChild(td);
  return td;
}

function displayUrl(value) {
  const url = new URL(value);
  return `${url.host}${url.pathname}${url.search ? "?…" : ""}`;
}

function formattedMatchRanges(source) {
  const outputOffsets = new Map();
  source.sourceMap.forEach((sourceOffset, outputOffset) => {
    if (sourceOffset !== null) outputOffsets.set(sourceOffset, outputOffset);
  });
  return source.matches.map(match => {
    const start = outputOffsets.get(match.start);
    const last = outputOffsets.get(match.end - 1);
    return start === undefined || last === undefined ? null : {
      start,
      end:last + 1,
      signal:match.signal,
    };
  }).filter(Boolean).sort((a, b) => a.start - b.start);
}

function appendHighlightedText(container, text, start, end, ranges) {
  let cursor = start;
  for (const range of ranges) {
    const highlightStart = Math.max(start, range.start, cursor);
    const highlightEnd = Math.min(end, range.end);
    if (highlightEnd <= highlightStart) continue;
    if (highlightStart > cursor) {
      container.appendChild(document.createTextNode(text.slice(cursor, highlightStart)));
    }
    const highlight = document.createElement("mark");
    highlight.className = "source-highlight";
    highlight.title = range.signal || "Matched source";
    highlight.textContent = text.slice(highlightStart, highlightEnd);
    container.appendChild(highlight);
    cursor = highlightEnd;
  }
  if (cursor < end) container.appendChild(document.createTextNode(text.slice(cursor, end)));
}

function evidenceListItem(evidence) {
  const evidenceItem = document.createElement("li");
  const lineNumber = document.createElement("span");
  lineNumber.className = "line-number";
  lineNumber.textContent = `Line ${evidence.line}`;
  const signalNames = document.createElement("span");
  signalNames.className = "line-signals";
  signalNames.textContent = evidence.signals.join(", ");
  const code = document.createElement("code");
  code.textContent = evidence.fullText || evidence.text;
  evidenceItem.append(lineNumber, signalNames, code);
  return evidenceItem;
}

async function loadSource(item) {
  if (sourceViews.has(item.url)) {
    const saved = sourceViews.get(item.url);
    saved.matches = item.scan?.evidence?.flatMap(evidence => evidence.matches || []) || [];
    return saved;
  }
  if (sourcePromises.has(item.url)) return sourcePromises.get(item.url);
  sourceLoading.add(item.url);
  const pending = request({type: "getSource", url: item.url, tabId: activeTabId})
    .then(result => {
    const formatted = ScriptFormatter.formatWithMap(result.source);
    const source = {
      raw: result.source,
      formatted: formatted.code,
      sourceMap: formatted.sourceMap,
      matches: item.scan?.evidence?.flatMap(evidence => evidence.matches || []) || [],
      rawMode: false,
    };
    sourceViews.set(item.url, source);
    return source;
    });
  sourcePromises.set(item.url, pending);
  try {
    return await pending;
  } finally {
    sourceLoading.delete(item.url);
    sourcePromises.delete(item.url);
  }
}

async function openCodeDialog(item, state) {
  if (!state.sourceUrls.includes(item.url)) {
    status.textContent = "Fetched source is no longer available in the bounded cache.";
    return;
  }
  activeCodeUrl = item.url;
  codeDialogTitle.textContent = "Script source";
  codeDialogUrl.textContent = item.url;
  fullScriptCode.textContent = "Loading source…";
  toggleCodeFormat.disabled = true;
  codeDialog.showModal();
  try {
    const source = await loadSource(item);
    if (!source || activeCodeUrl !== item.url) return;
    renderCodeDialog();
  } catch (error) {
    fullScriptCode.textContent = error.message;
    status.textContent = error.message;
  }
}

function renderCodeDialog() {
  const source = sourceViews.get(activeCodeUrl);
  if (!source) return;
  codeDialogTitle.textContent = "Script source";
  codeDialogUrl.textContent = activeCodeUrl;
  toggleCodeFormat.textContent = source.rawMode ? "Show formatted" : "Show raw";
  toggleCodeFormat.disabled = false;
  const text = source.rawMode ? source.raw : source.formatted;
  const ranges = source.rawMode
    ? source.matches.map(match => ({
      start:match.start, end:match.end, signal:match.signal,
    })).sort((a, b) => a.start - b.start)
    : formattedMatchRanges(source);
  const fragment = document.createDocumentFragment();
  appendHighlightedText(fragment, text, 0, text.length, ranges);
  fullScriptCode.replaceChildren(fragment);
  const firstHighlight = fullScriptCode.querySelector(".source-highlight");
  if (firstHighlight && !source.rawMode) {
    const scroller = fullScriptCode.parentElement;
    scroller.scrollTop = Math.max(0, firstHighlight.offsetTop - scroller.offsetTop - 24);
  }
}

function matchedCodeSections(item, state) {
  const section = document.createElement("section");
  section.className = "matched-code-sections";
  const title = document.createElement("h3");
  title.textContent = "Matched code sections";
  section.appendChild(title);
  const saved = sourceViews.get(item.url);
  if (!state.sourceUrls.includes(item.url)) {
    const message = document.createElement("p");
    message.textContent = "Fetched source is no longer available in the bounded cache.";
    section.appendChild(message);
    return section;
  }
  if (!saved) {
    const loadButton = document.createElement("button");
    loadButton.type = "button";
    loadButton.textContent = sourceLoading.has(item.url) ? "Loading matched code…" : "Load matched code";
    loadButton.disabled = sourceLoading.has(item.url);
    loadButton.addEventListener("click", async () => {
      try {
        await loadSource(item);
        await load();
      } catch (error) {
        status.textContent = error.message;
      }
    });
    section.appendChild(loadButton);
    return section;
  }
  const matches = formattedMatchRanges(saved);
  const ranges = matches.map(match => ({
    start:Math.max(0, match.start - 180),
    end:Math.min(saved.formatted.length, match.end + 420),
  })).sort((a, b) => a.start - b.start);
  const mergedRanges = [];
  for (const range of ranges) {
    const previous = mergedRanges[mergedRanges.length - 1];
    if (previous && range.start <= previous.end + 1) {
      previous.end = Math.max(previous.end, range.end);
    } else {
      mergedRanges.push({...range});
    }
  }
  for (const range of mergedRanges) {
    const code = document.createElement("code");
    appendHighlightedText(code, saved.formatted, range.start, range.end, matches);
    const pre = document.createElement("pre");
    pre.className = "matched-code";
    pre.appendChild(code);
    section.appendChild(pre);
  }
  return section;
}

const SIGNALS = [
  ["evalSinks", "eval/Fn"],
  ["timerSinks", "Timers"],
  ["decoderCalls", "Decoders"],
  ["base64Strings", "Base64"],
  ["hexCount", "Hex"],
  ["concatChains", "Concat"],
];

function drawChart(items) {
  const context = chart.getContext("2d");
  const width = chart.clientWidth;
  const height = chart.clientHeight;
  const ratio = window.devicePixelRatio || 1;
  chart.width = width * ratio;
  chart.height = height * ratio;
  context.scale(ratio, ratio);
  context.clearRect(0, 0, width, height);
  const totals = SIGNALS.map(([key]) =>
    items.reduce((sum, item) => sum + (item.scan?.stats?.[key] || 0), 0)
  );
  const max = Math.max(1, ...totals);
  const gap = 10;
  const barWidth = Math.max(12, (width - gap * (SIGNALS.length + 1)) / SIGNALS.length);
  context.font = "11px system-ui";
  context.textBaseline = "middle";
  SIGNALS.forEach(([, label], index) => {
    const x = gap + index * (barWidth + gap);
    const barHeight = Math.round((height - 38) * totals[index] / max);
    context.fillStyle = totals[index] ? "#d28b00" : "#7c8794";
    context.fillRect(x, height - 24 - barHeight, barWidth, barHeight);
    context.fillStyle = getComputedStyle(document.body).color;
    context.textAlign = "center";
    context.fillText(String(totals[index]), x + barWidth / 2, height - 31 - barHeight);
    context.fillText(label, x + barWidth / 2, height - 10);
  });
}

function render(state) {
  const tableScrollTop = tableWrap.scrollTop;
  const pageScrollTop = window.scrollY;
  protectionMode.checked = state.protectionEnabled;
  siteProtectionMode.disabled = !activeSiteHost;
  siteInherit.disabled = !activeSiteHost;
  const hasExactSiteOverride = Boolean(activeSiteHost &&
    Object.hasOwn(state.siteProtection || {}, activeSiteHost));
  siteInherit.hidden = !hasExactSiteOverride;
  siteProtectionMode.checked = Boolean(state.protectionEnabledOnSite);
  siteProtectionLabel.textContent = activeSiteHost
    ? `Protection on this site (${activeSiteHost})`
    : "Protection on this site";
  siteModeDescription.textContent = !activeSiteHost
    ? "Site-specific protection is available on HTTP(S) pages."
    : hasExactSiteOverride
      ? "This site has an override; subdomains are included."
      : state.siteOverrideHost
        ? `This site follows the ${state.siteProtection[state.siteOverrideHost] ? "enabled" : "disabled"} override for ${state.siteOverrideHost}.`
        : "This site follows the global setting; subdomains are included.";
  if (!scanLimitDirty) scanLimitInput.value = String(state.scanLimitKiB || 512);
  table.replaceChildren();
  const items = state.observed || [];
  for (const option of securityLevelOptions) {
    option.checked = option.value === (state.securityLevel || "medium");
  }
  findingItems = items.filter(item => item.scan?.verdict === "suspicious");
  if (!findingItems.some(item => item.url === selectedFindingUrl)) {
    selectedFindingUrl = findingItems[0]?.url;
  }
  const selectedFindingIndex = findingItems.findIndex(item =>
    item.url === selectedFindingUrl
  );
  previousFinding.disabled = selectedFindingIndex <= 0;
  nextFinding.disabled = selectedFindingIndex < 0 ||
    selectedFindingIndex >= findingItems.length - 1;
  findingPosition.textContent = findingItems.length
    ? `${selectedFindingIndex + 1} / ${findingItems.length} findings`
    : "0 findings";
  findingRows = new Map();
  const hasPendingRetry = items.some(item =>
    item.scan?.verdict === "no heuristic match" &&
    state.protectionEnabledOnSite &&
    (state.protectionEnabled
      ? state.autoAllowedUrls.includes(item.url)
      : state.siteAutoAllowedUrls?.[state.siteOverrideHost || activeSiteHost]?.includes(item.url)) &&
    item.scannedAt > item.firstSeen
  );
  const scanInProgress = items.some(item => item.scan?.verdict === "scanning");
  const noMatchNeedsApproval = items.some(item =>
    item.scan?.verdict === "no heuristic match" &&
    state.protectionEnabledOnSite &&
    !(state.protectionEnabled
      ? state.allowedUrls.includes(item.url) || state.autoAllowedUrls.includes(item.url) ||
        state.blockedUrls.includes(item.url)
      : state.siteAutoAllowedUrls?.[state.siteOverrideHost || activeSiteHost]?.includes(item.url) ||
        state.siteBlockedUrls?.[state.siteOverrideHost || activeSiteHost]?.includes(item.url))
  );
  reloadPage.hidden = !hasPendingRetry || scanInProgress;
  if (reloadPage.hidden && scanInProgress) {
    status.textContent = "Scanning scripts… Reload will be available when scanning finishes.";
  } else if (!reloadPage.hidden) {
    status.textContent = "No heuristic matches found. Reload once to retry blocked requests; the scan will be reused.";
  } else if (noMatchNeedsApproval) {
    status.textContent = "A script has no heuristic match and no allow rule yet. Review its policy or allow the exact URL.";
  } else if (items.some(item => item.scan?.verdict === "no heuristic match")) {
    status.textContent = "No heuristic matches found; policy rules are applied for this page.";
  }
  drawChart(items);
  if (!items.length) {
    const row = table.insertRow();
    const empty = cell(row, "No script requests observed for this page yet.");
    empty.colSpan = 5;
    restoreScrollPosition(tableScrollTop, pageScrollTop);
    return;
  }

  for (const item of items) {
    const result = item.scan;
    const manuallyAllowed = state.allowedUrls.includes(item.url);
    const automaticallyAllowed = state.autoAllowedUrls.includes(item.url);
    const manuallyBlocked = state.blockedUrls.includes(item.url);
    const scopedHost = state.siteOverrideHost || activeSiteHost;
    const scopedAllowed = state.siteAutoAllowedUrls?.[scopedHost]?.includes(item.url);
    const scopedBlocked = state.siteBlockedUrls?.[scopedHost]?.includes(item.url);
    const allowed = state.protectionEnabled
      ? manuallyAllowed || automaticallyAllowed
      : Boolean(scopedAllowed);
    const row = table.insertRow();
    row.dataset.scriptUrl = item.url;
    row.classList.toggle("expanded", openScriptDetails.has(item.url));
    findingRows.set(item.url, row);
    const detailsRow = table.insertRow();
    const detailsCell = cell(detailsRow, "");
    detailsCell.colSpan = 5;
    detailsRow.className = "script-details";
    detailsRow.hidden = !openScriptDetails.has(item.url);
    const detailsHeading = document.createElement("strong");
    detailsHeading.textContent = "Scan evidence";
    detailsCell.appendChild(detailsHeading);
    if (result?.stats) {
      const signalGrid = document.createElement("dl");
      signalGrid.className = "signal-grid";
      for (const [key, label] of SIGNALS) {
        const signal = document.createElement("div");
        const term = document.createElement("dt");
        term.textContent = label;
        const value = document.createElement("dd");
        value.textContent = result.stats[key] ?? 0;
        signal.append(term, value);
        signalGrid.appendChild(signal);
      }
      detailsCell.appendChild(signalGrid);
    }
    if (result?.sha256) {
      const fingerprint = document.createElement("p");
      fingerprint.className = "source-fingerprint";
      fingerprint.textContent = `SHA-256: ${result.sha256}`;
      detailsCell.appendChild(fingerprint);
    }
    if (result?.evidence?.length) {
      const evidenceList = document.createElement("ol");
      evidenceList.className = "evidence-list";
      for (const evidence of result.evidence) {
        evidenceList.appendChild(evidenceListItem(evidence));
      }
      detailsCell.appendChild(evidenceList);
      if (result.evidenceTruncated) {
        const limitNote = document.createElement("p");
        limitNote.textContent = "Additional matching lines were omitted.";
        detailsCell.appendChild(limitNote);
      }
    } else {
      const explanation = document.createElement("p");
      explanation.textContent = result?.verdict === "no heuristic match"
        ? "No suspicious lines matched the configured heuristics."
        : result?.reason || "No source lines are available for this script.";
      detailsCell.appendChild(explanation);
    }
    if (result?.evidence?.length) {
      detailsCell.appendChild(matchedCodeSections(item, state));
    }
    if (result?.verdict === "suspicious") row.classList.add("suspicious");
    if (item.url === selectedFindingUrl) row.classList.add("selected-finding");
    if (allowed) row.classList.add("allowed");
    const urlCell = cell(row, "");
    const inspect = document.createElement("button");
    inspect.type = "button";
    inspect.className = "script-inspect";
    inspect.textContent = displayUrl(item.url);
    inspect.title = "Show scan evidence and suspicious source lines.";
    inspect.setAttribute("aria-expanded", String(!detailsRow.hidden));
    inspect.addEventListener("click", () => {
      openCodeDialog(item, state).catch(error => {
        status.textContent = error.message;
      });
    });
    urlCell.appendChild(inspect);
    inspect.title = "Open the full cached script source.";
    inspect.setAttribute("aria-label", `Open source code for ${displayUrl(item.url)}`);
    row.addEventListener("click", async event => {
      if (event.target.closest("button, a, input, select, textarea")) return;
      const expanded = openScriptDetails.has(item.url);
      if (expanded) {
        openScriptDetails.delete(item.url);
      } else {
        openScriptDetails.add(item.url);
        if (result?.evidence?.length && state.sourceUrls.includes(item.url) &&
            !sourceViews.has(item.url)) {
          try {
            await loadSource(item);
          } catch (error) {
            status.textContent = error.message;
          }
        }
      }
      await load();
    });
    const policy = !state.protectionEnabledOnSite
      ? state.protectionEnabled ? "Allowed (off on this site)" : "Allowed (protection off)" :
      allowed ? manuallyAllowed ? "Allowed (manual)" :
        scopedAllowed ? "Allowed (site rule)" : "Allowed (no heuristic match)" :
      (state.protectionEnabled ? manuallyBlocked : scopedBlocked)
        ? "Blocked (manually revoked)" :
      result?.allowError ? "No heuristic match (auto-allow failed)" :
      result?.verdict === "insecure" ? "Blocked (HTTP)" :
      result?.verdict === "suspicious" ? "Blocked (heuristic match)" :
      result?.verdict === "no heuristic match" ? "No heuristic match (allow pending)" :
      result?.verdict === "scanning" ? "Blocked (scanning)" :
      result?.verdict === "skipped" ? "Blocked (not scanned)" :
      result?.verdict === "error" ? "Blocked (scan failed)" : "Blocked";
    const policyCell = cell(row, policy, result?.allowError || result?.reason || "");
    policyCell.className = "policy-cell";
    if (allowed) policyCell.classList.add("policy-allowed");
    else if (result?.verdict === "suspicious" || result?.allowError ||
        manuallyBlocked || result?.verdict === "insecure") {
      policyCell.classList.add("policy-blocked");
    }
    const signalTotal = result?.stats
      ? SIGNALS.reduce((total, [key]) => total + (result.stats[key] || 0), 0)
      : null;
    const findingsCell = cell(row, "");
    findingsCell.className = "findings-summary";
    findingsCell.title = "Expand this row to see individual signal counts.";
    const findingsBadge = document.createElement("span");
    findingsBadge.className = "findings-badge";
    findingsBadge.textContent = signalTotal === null
      ? "—"
      : `${signalTotal} signal${signalTotal === 1 ? "" : "s"}`;
    findingsCell.appendChild(findingsBadge);
    const expandMark = document.createElement("span");
    expandMark.className = "expand-mark";
    expandMark.textContent = openScriptDetails.has(item.url) ? "⌃" : "⌄";
    expandMark.setAttribute("aria-hidden", "true");
    findingsCell.appendChild(expandMark);
    const details = result?.explanations?.length
      ? result.explanations.join("\n")
      : result?.reason || "No configured heuristic matched.";
    cell(row, details, details);
    if (result?.verdict === "suspicious") row.classList.add("suspicious");
    const action = cell(row, "");
    if (state.protectionEnabledOnSite && allowed) {
      const revoke = document.createElement("button");
      revoke.type = "button";
      revoke.textContent = "Revoke";
      revoke.title = "Revoke this exact URL and block it again.";
      revoke.addEventListener("click", async () => {
        revoke.disabled = true;
        try {
          await request({type: "revokeExact", url: item.url, siteHost:activeSiteHost});
          status.textContent = "Exact URL revoked and blocked. Reload to retry.";
          await load();
        } catch (error) {
          status.textContent = error.message;
          revoke.disabled = false;
        }
      });
      action.appendChild(revoke);
    } else if (state.protectionEnabledOnSite) {
      const allow = document.createElement("button");
      allow.type = "button";
      allow.textContent = "Allow";
      allow.title = "Manually allow this exact script URL; reload the page to apply.";
      allow.addEventListener("click", async () => {
        allow.disabled = true;
        try {
          await request({
            type: "allowExact", url: item.url, tabId: activeTabId, siteHost:activeSiteHost,
          });
          status.textContent = "Exact URL allowed. Reload to retry.";
          await load();
        } catch (error) {
          status.textContent = error.message;
          allow.disabled = false;
        }
      });
      action.appendChild(allow);
    }
    if (!allowed && result?.verdict === "not-scanned") {
      const scan = document.createElement("button");
      scan.type = "button";
      scan.textContent = "Scan";
      scan.title = "Fetch and inspect this script without executing it.";
      scan.addEventListener("click", async () => {
        scan.disabled = true;
        status.textContent = "Fetching script source…";
        try {
          await request({type: "scan", url: item.url, tabId: activeTabId});
          status.textContent = "Scan complete. Reload the website to retry blocked requests.";
          await load();
        } catch (error) {
          status.textContent = error.message;
          scan.disabled = false;
        }
      });
      action.appendChild(scan);
    }
    if (!action.childElementCount) {
      action.textContent = "—";
    }
  }
  restoreScrollPosition(tableScrollTop, pageScrollTop);
}

function restoreScrollPosition(tableScrollTop, pageScrollTop) {
  tableWrap.scrollTop = Math.min(
    tableScrollTop,
    Math.max(0, tableWrap.scrollHeight - tableWrap.clientHeight)
  );
  window.scrollTo(0, pageScrollTop);
}

async function moveFinding(direction) {
  const currentIndex = findingItems.findIndex(item => item.url === selectedFindingUrl);
  const nextIndex = currentIndex + direction;
  if (nextIndex < 0 || nextIndex >= findingItems.length) return;
  const item = findingItems[nextIndex];
  selectedFindingUrl = item.url;
  openScriptDetails.add(item.url);
  await load();
  findingRows.get(item.url)?.scrollIntoView({block: "center", behavior: "smooth"});
}

async function load(scans = new Map()) {
  const state = await request({
    type: "getState", tabId: activeTabId, siteHost:activeSiteHost,
  });
  render(state);
}

previousFinding.addEventListener("click", () => {
  moveFinding(-1).catch(error => {
    status.textContent = error.message;
  });
});

nextFinding.addEventListener("click", () => {
  moveFinding(1).catch(error => {
    status.textContent = error.message;
  });
});

closeCodeDialog.addEventListener("click", () => codeDialog.close());
toggleCodeFormat.addEventListener("click", () => {
  const source = sourceViews.get(activeCodeUrl);
  if (!source) return;
  source.rawMode = !source.rawMode;
  renderCodeDialog();
});

(async () => {
  try {
    const [tab] = await api.tabs.query({active: true, currentWindow: true});
    activeTabId = tab?.id;
    if (activeTabId === undefined) throw new Error("No active tab");
    try {
      const tabUrl = new URL(tab.url);
      if (["http:", "https:"].includes(tabUrl.protocol)) {
        activeSiteHost = tabUrl.hostname.toLowerCase();
      }
    } catch {}
    await load();
    protectionMode.addEventListener("change", async () => {
      protectionMode.disabled = true;
      try {
        await request({type: "setProtection", enabled: protectionMode.checked,
          tabId: activeTabId});
        status.textContent = protectionMode.checked
          ? "Protection enabled. HTTP and suspicious scripts are blocked; scripts with no heuristic match are allowed."
          : "Protection disabled. This extension now allows all scripts.";
        await load();
      } catch (error) {
        status.textContent = error.message;
        protectionMode.checked = !protectionMode.checked;
      } finally {
        protectionMode.disabled = false;
      }
    });
    if (!/^https?:/.test(tab.url || "")) {
      status.textContent = "Only HTTP(S) pages can be controlled.";
    } else {
      status.textContent = "Reload after policy changes to retry previously blocked requests.";
    }
    siteProtectionMode.addEventListener("change", async () => {
      siteProtectionMode.disabled = true;
      try {
        await request({
          type:"setSiteProtection",
          enabled:siteProtectionMode.checked,
          siteHost:activeSiteHost,
          tabId:activeTabId,
        });
        status.textContent = `Protection ${siteProtectionMode.checked ? "enabled" : "disabled"} on ${activeSiteHost} and its subdomains. Reload to apply to previously requested scripts.`;
        await load();
      } catch (error) {
        status.textContent = error.message;
        siteProtectionMode.checked = !siteProtectionMode.checked;
      } finally {
        siteProtectionMode.disabled = !activeSiteHost;
      }
    });
    siteInherit.addEventListener("click", async () => {
      siteInherit.disabled = true;
      try {
        await request({
          type:"setSiteProtection", enabled:null, siteHost:activeSiteHost, tabId:activeTabId,
        });
        status.textContent = `Protection on ${activeSiteHost} now follows the global setting.`;
        await load();
      } catch (error) {
        status.textContent = error.message;
      } finally {
        siteInherit.disabled = false;
      }
    });
  } catch (error) {
    status.textContent = error.message;
  }
})();

reloadPage.addEventListener("click", async () => {
  reloadPage.disabled = true;
  try {
    await api.tabs.reload(activeTabId);
  } catch (error) {
    status.textContent = error.message;
    reloadPage.disabled = false;
  }
});

scanLimitInput.addEventListener("input", () => {
  scanLimitDirty = true;
});

scanLimitForm.addEventListener("submit", async event => {
  event.preventDefault();
  if (!scanLimitForm.reportValidity()) return;
  const scanLimitKiB = Number(scanLimitInput.value);
  if (!Number.isInteger(scanLimitKiB) || scanLimitKiB < 64 || scanLimitKiB > 15360) {
    scanLimitInput.setCustomValidity("Enter a whole number from 64 to 15360 KiB.");
    scanLimitInput.reportValidity();
    return;
  }
  scanLimitInput.setCustomValidity("");
  scanLimitInput.disabled = true;
  status.textContent = `Saving ${scanLimitKiB} KiB scan limit and rescanning observed scripts…`;
  try {
    await request({type:"setScanLimit", scanLimitKiB, tabId:activeTabId});
    scanLimitDirty = false;
    status.textContent = `Scan limit set to ${scanLimitKiB} KiB. Observed scripts were rescanned.`;
    await load();
  } catch (error) {
    status.textContent = error.message;
  } finally {
    scanLimitInput.disabled = false;
  }
});

for (const option of securityLevelOptions) {
  option.addEventListener("change", () => {
    const level = option.value;
    securityLevelOptions.forEach(input => { input.disabled = true; });
    status.textContent = `Applying ${level} security level and rescanning observed scripts…`;
    request({type:"setSecurityLevel", level, tabId:activeTabId}).then(async () => {
      securityLevelStatus.textContent = `${level} security level applied`;
      status.textContent = `${level[0].toUpperCase()}${level.slice(1)} security level applied. Observed scripts were rescanned.`;
      await load();
    }).catch(error => {
      status.textContent = error.message;
      load().catch(loadError => { status.textContent = loadError.message; });
    }).finally(() => {
      securityLevelOptions.forEach(input => { input.disabled = false; });
    });
  });
}

api.storage.onChanged?.addListener((changes, area) => {
  if ((area === "session" && changes.observed) ||
      (area === "local" && Object.keys(changes).some(key =>
        ["protectionEnabled", "allowedUrls", "autoAllowedUrls", "blockedUrls",
          "analysisTests", "securityLevel", "scanLimitKiB", "siteProtection",
          "siteAutoAllowedUrls", "siteBlockedUrls"]
          .includes(key)))) {
    load().catch(error => {
      status.textContent = error.message;
    });
  }
});
