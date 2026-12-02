"use strict";

const api = globalThis.browser || globalThis.chrome;
const table = document.querySelector("#scripts");
const tableWrap = document.querySelector(".table-wrap");
const status = document.querySelector("#status");
const protectionMode = document.querySelector("#protection-mode");
const reloadPage = document.querySelector("#reload-page");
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
const openScriptDetails = new Set();
let findingItems = [];
let selectedFindingUrl;
let findingRows = new Map();
const sourceViews = new Map();
const sourceLoading = new Set();
const sourcePromises = new Map();
let activeCodeUrl;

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
  if (sourceViews.has(item.url)) return sourceViews.get(item.url);
  if (sourcePromises.has(item.url)) return sourcePromises.get(item.url);
  sourceLoading.add(item.url);
  const pending = request({type: "getSource", url: item.url, tabId: activeTabId})
    .then(result => {
    const source = {
      raw: result.source,
      formatted: ScriptFormatter.format(result.source),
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
  fullScriptCode.textContent = source.rawMode ? source.raw : source.formatted;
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
  const lines = saved.raw.split(/\r?\n/);
  const ranges = item.scan.evidence.map(match => ({
    start: Math.max(1, match.line - 2),
    end: Math.min(lines.length, match.line + 2),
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
    code.textContent = lines.slice(range.start - 1, range.end)
      .map((line, index) => `${range.start + index} │ ${line}`)
      .join("\n");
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

function exportFindings(state, format) {
  const report = {
    product: "YesScript",
    generatedAt: new Date().toISOString(),
    protectionEnabled: state.protectionEnabled,
    heuristicDisclaimer: "Signals are heuristics, not a safety score or proof of malware.",
    scripts: state.observed.map(({url, firstSeen, scan}) => ({
      url,
      firstSeen: new Date(firstSeen).toISOString(),
      verdict: scan?.verdict || "not-scanned",
      reason: scan?.reason || "",
      rules: scan?.rules || [],
      explanations: scan?.explanations || [],
      evidence: scan?.evidence || [],
      evidenceTruncated: scan?.evidenceTruncated || false,
      stats: scan?.stats || null,
      manuallyAllowed: state.allowedUrls.includes(url),
      automaticallyAllowed: state.autoAllowedUrls.includes(url),
      manuallyBlocked: state.blockedUrls.includes(url),
      autoAllowError: scan?.allowError || "",
    })),
  };
  let content, type, extension;
  if (format === "json") {
    content = JSON.stringify(report, null, 2);
    type = "application/json";
    extension = "json";
  } else {
    const columns = ["url", "verdict", "reason", "rules", "evidence",
      "manuallyAllowed", "automaticallyAllowed", "manuallyBlocked", ...SIGNALS.map(([key]) => key)];
    const escape = value => `"${String(value ?? "").replaceAll('"', '""')}"`;
    content = [
      columns.join(","),
      ...report.scripts.map(script => [
        script.url,
        script.verdict,
        script.reason,
        script.explanations.join("; "),
        script.evidence.map(item =>
          `line ${item.line} [${item.signals.join(", ")}]: ${item.text}`
        ).join("\n"),
        script.manuallyAllowed,
        script.automaticallyAllowed,
        script.manuallyBlocked,
        ...SIGNALS.map(([key]) => script.stats?.[key] ?? ""),
      ].map(escape).join(",")),
    ].join("\r\n");
    type = "text/csv";
    extension = "csv";
  }
  const blobUrl = URL.createObjectURL(new Blob([content], {type}));
  const link = document.createElement("a");
  link.href = blobUrl;
  link.download = `script-findings-${new Date().toISOString().replaceAll(":", "-")}.${extension}`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
}

function render(state) {
  const tableScrollTop = tableWrap.scrollTop;
  const pageScrollTop = window.scrollY;
  protectionMode.checked = state.protectionEnabled;
  table.replaceChildren();
  const items = state.observed || [];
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
    state.protectionEnabled &&
    state.autoAllowedUrls.includes(item.url) &&
    item.scannedAt > item.firstSeen
  );
  const scanInProgress = items.some(item => item.scan?.verdict === "scanning");
  const cleanNeedsApproval = items.some(item =>
    item.scan?.verdict === "no heuristic match" &&
    state.protectionEnabled &&
    !state.allowedUrls.includes(item.url) &&
    !state.autoAllowedUrls.includes(item.url) &&
    !state.blockedUrls.includes(item.url)
  );
  reloadPage.hidden = !hasPendingRetry || scanInProgress;
  if (reloadPage.hidden && scanInProgress) {
    status.textContent = "Scanning scripts… Reload will be available when scanning finishes.";
  } else if (!reloadPage.hidden) {
    status.textContent = "Clean scan complete. Reload once to retry blocked requests; the scan will be reused.";
  } else if (cleanNeedsApproval) {
    status.textContent = "A clean script has no allow rule yet. Review its policy details or choose Allow clean script.";
  } else if (items.some(item => item.scan?.verdict === "no heuristic match")) {
    status.textContent = "Clean script scan results are already applied for this page.";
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
    const allowed = manuallyAllowed || automaticallyAllowed;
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
    const policy = !state.protectionEnabled ? "Allowed (protection off)" :
      allowed ? manuallyAllowed ? "Allowed (manual)" : "Allowed (clean scan)" :
      manuallyBlocked ? "Blocked (manually revoked)" :
      result?.allowError ? "Clean scan (auto-allow failed)" :
      result?.verdict === "insecure" ? "Blocked (HTTP)" :
      result?.verdict === "suspicious" ? "Blocked (heuristic match)" :
      result?.verdict === "no heuristic match" ? "Clean scan (allow pending)" :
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
    if (state.protectionEnabled && allowed) {
      const revoke = document.createElement("button");
      revoke.type = "button";
      revoke.textContent = "Revoke";
      revoke.title = "Revoke this exact URL and block it again.";
      revoke.addEventListener("click", async () => {
        revoke.disabled = true;
        try {
          await request({type: "revokeExact", url: item.url});
          status.textContent = "Exact URL revoked and blocked. Reload to retry.";
          await load();
        } catch (error) {
          status.textContent = error.message;
          revoke.disabled = false;
        }
      });
      action.appendChild(revoke);
    } else if (state.protectionEnabled) {
      const allow = document.createElement("button");
      allow.type = "button";
      allow.textContent = "Allow";
      allow.title = "Manually allow this exact script URL; reload the page to apply.";
      allow.addEventListener("click", async () => {
        allow.disabled = true;
        try {
          await request({type: "allowExact", url: item.url, tabId: activeTabId});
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
  const state = await request({type: "getState", tabId: activeTabId});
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
    await load();
    protectionMode.addEventListener("change", async () => {
      protectionMode.disabled = true;
      try {
        await request({type: "setProtection", enabled: protectionMode.checked,
          tabId: activeTabId});
        status.textContent = protectionMode.checked
          ? "Protection enabled. HTTP and suspicious scripts are blocked; clean HTTPS scripts are allowed."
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

document.querySelector("#export-json").addEventListener("click", async () => {
  try {
    exportFindings(await request({type: "getState", tabId: activeTabId}), "json");
  } catch (error) {
    status.textContent = error.message;
  }
});

document.querySelector("#export-csv").addEventListener("click", async () => {
  try {
    exportFindings(await request({type: "getState", tabId: activeTabId}), "csv");
  } catch (error) {
    status.textContent = error.message;
  }
});

setInterval(() => {
  if (activeTabId !== undefined) load().catch(error => {
    status.textContent = error.message;
  });
}, 1500);
