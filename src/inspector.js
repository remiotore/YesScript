"use strict";

globalThis.ScriptInspector = (() => {
  const DEFAULTS = Object.freeze({
    maxSize: 512 * 1024,
    minBase64Length: 64,
    minHexEscapes: 8,
    minConcatChain: 6,
    minPayloadRatio: 0.15,
  });

  const RX = {
    evalSink: /\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(/,
    timerSink: /\b(?:setTimeout|setInterval)\s*\(\s*(?:['"`]|[^)]*\+\s*['"`])/,
    decoder: /\b(?:atob|decodeURIComponent|unescape|fromCharCode|base64_decode|Base64\.decode)\s*\(/i,
    hexEscape: /\\x[0-9a-fA-F]{2}/g,
    createScript: /\bcreateElement\s*\(\s*['"`]script['"`]\s*\)/i,
    domInsert: /\b(?:appendChild|insertBefore|replaceChild|append)\s*\(/,
    srcAssign: /\.src\s*=(?!=)/,
    textAssign: /\.(?:text|textContent|innerHTML)\s*=(?!=)/,
    blobScript: /\bcreateObjectURL\s*\(\s*new\s+Blob\b[\s\S]*?javascript/i,
  };

  function stripComments(source) {
    let out = "", quote = null;
    for (let i = 0; i < source.length;) {
      const c = source[i], n = source[i + 1];
      if (quote) {
        out += c;
        if (c === "\\" && n) {
          out += n;
          i += 2;
          continue;
        }
        if (c === quote) quote = null;
        i++;
      } else if (c === "/" && n === "/") {
        while (i < source.length && source[i] !== "\n") i++;
        out += "\n";
      } else if (c === "/" && n === "*") {
        i += 2;
        while (i < source.length && !(source[i] === "*" && source[i + 1] === "/")) {
          out += source[i] === "\n" || source[i] === "\r" ? source[i] : " ";
          i++;
        }
        i += 2;
        out += " ";
      } else {
        if (c === "'" || c === '"' || c === "`") quote = c;
        out += c;
        i++;
      }
    }
    return out;
  }

  function count(rx, text) {
    return (text.match(rx) || []).length;
  }

  function countMatches(rx, text) {
    return count(new RegExp(rx.source, `${rx.flags}g`), text);
  }

  function collectEvidence(source, code, cfg) {
    const base64 = new RegExp(`['"\`][A-Za-z0-9+/=]{${cfg.minBase64Length},}['"\`]`, "g");
    const concat = new RegExp(
      `(['"\`][^'"\`]{0,120}['"\`]\\s*\\+\\s*){${cfg.minConcatChain},}`, "g");
    const signals = [
      ["eval/Function", RX.evalSink],
      ["string timer", RX.timerSink],
      ["decoder", RX.decoder],
      ["Base64 literal", base64],
      ["hex escapes", RX.hexEscape],
      ["string concatenation", concat],
      ["script creation", RX.createScript],
      ["DOM insertion", RX.domInsert],
      ["script src", RX.srcAssign],
      ["script text", RX.textAssign],
      ["blob script", RX.blobScript],
    ];
    const findings = [];
    let truncated = false;
    for (const [index, line] of code.split(/\r?\n/).entries()) {
      let firstMatch = -1;
      const matchedSignals = [];
      for (const [label, pattern] of signals) {
        const flags = pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`;
        const matcher = new RegExp(pattern.source, flags);
        let match;
        while ((match = matcher.exec(line))) {
          if (!matchedSignals.includes(label)) matchedSignals.push(label);
          if (firstMatch < 0 || match.index < firstMatch) firstMatch = match.index;
          if (!match[0].length) matcher.lastIndex++;
        }
      }
      if (firstMatch < 0) continue;
      if (findings.length >= 30) {
        truncated = true;
        break;
      }
      const start = Math.max(0, Math.min(firstMatch - 120, line.length - 1200));
      const end = Math.min(line.length, start + 1200);
      const previewEnd = Math.min(end, start + 240);
      findings.push({
        line: index + 1,
        text: `${start ? "..." : ""}${line.slice(start, previewEnd)}${previewEnd < line.length ? "..." : ""}`,
        fullText: `${start ? "..." : ""}${line.slice(start, end)}${end < line.length ? "..." : ""}`,
        truncated: end < line.length,
        signals: matchedSignals,
      });
    }
    return {findings, truncated};
  }

  const RULES = [
    {
      id: "eval-decoder",
      explanation: "eval/Function + decoder + encoded literal",
      detect: (code, s, cfg) => RX.evalSink.test(code) && RX.decoder.test(code) &&
        (s.base64Strings > 0 || s.hexCount >= cfg.minHexEscapes),
    },
    {
      id: "timer-string",
      explanation: "string-based timer + encoded payload or decoder",
      detect: (code, s, cfg) => RX.timerSink.test(code) &&
        (RX.decoder.test(code) || s.base64Strings > 0 || s.hexCount >= cfg.minHexEscapes),
    },
    {
      id: "script-injection",
      explanation: "script creation + DOM insertion + source/text assignment + obfuscation",
      detect: (code, s, cfg) => RX.createScript.test(code) && RX.domInsert.test(code) &&
        (RX.srcAssign.test(code) || RX.textAssign.test(code)) && s.obfuscated(cfg),
    },
    {
      id: "computed-src",
      explanation: "computed script source + decoding/concatenation + DOM insertion",
      detect: (code, s, cfg) => RX.srcAssign.test(code) &&
        (RX.decoder.test(code) || s.concatChains > 0 || s.hexCount >= cfg.minHexEscapes) &&
        (RX.createScript.test(code) || RX.domInsert.test(code) || RX.blobScript.test(code)),
    },
    {
      id: "hex-payload",
      explanation: "dense hex escapes + eval or decoder",
      detect: (code, s, cfg) => s.hexCount >= cfg.minHexEscapes &&
        s.hexRatio >= cfg.minPayloadRatio && (RX.evalSink.test(code) || RX.decoder.test(code)),
    },
    {
      id: "base64-payload",
      explanation: "long Base64 literal + decoder/eval + script-related behavior",
      detect: (code, s) => s.base64Strings > 0 &&
        (RX.decoder.test(code) || RX.evalSink.test(code)) &&
        (RX.srcAssign.test(code) || RX.domInsert.test(code) || RX.timerSink.test(code)),
    },
    {
      id: "concat-payload",
      explanation: "long string concatenation + eval, decoder, or script source",
      detect: (code, s) => s.concatChains > 0 &&
        (RX.evalSink.test(code) || RX.decoder.test(code) || RX.srcAssign.test(code)),
    },
  ];

  function analyze(source, options = {}) {
    const cfg = {...DEFAULTS, ...options};
    if (typeof source !== "string") {
      throw new TypeError("Script source must be text");
    }
    if (source.length > cfg.maxSize) {
      return {verdict: "skipped", reason: "too-large", stats: null, rules: []};
    }

    const code = stripComments(source);
    const stats = {
      size: source.length,
      evalSinks: count(/\beval\s*\(|\b(?:new\s+)?Function\s*\(/g, code),
      timerSinks: countMatches(RX.timerSink, code),
      decoderCalls: countMatches(RX.decoder, code),
      hexCount: count(RX.hexEscape, code),
      base64Strings: count(
        new RegExp(`['"\`][A-Za-z0-9+/=]{${cfg.minBase64Length},}['"\`]`, "g"), code),
      concatChains: count(new RegExp(
        `(['"\`][^'"\`]{0,120}['"\`]\\s*\\+\\s*){${cfg.minConcatChain},}`, "g"), code),
      scriptCreations: countMatches(RX.createScript, code),
      domInsertions: countMatches(RX.domInsert, code),
      srcAssignments: countMatches(RX.srcAssign, code),
      textAssignments: countMatches(RX.textAssign, code),
    };
    stats.hexRatio = stats.size ? stats.hexCount * 4 / stats.size : 0;
    const detectionStats = {...stats, obfuscated: c => stats.base64Strings > 0 ||
      stats.hexCount >= c.minHexEscapes ||
      stats.concatChains > 0 || RX.decoder.test(code)};
    const rules = RULES.filter(rule => rule.detect(code, detectionStats, cfg));
    const hasSignals = stats.evalSinks || stats.timerSinks || stats.decoderCalls ||
      stats.hexCount || stats.base64Strings || stats.concatChains ||
      stats.scriptCreations || stats.domInsertions || stats.srcAssignments ||
      stats.textAssignments;
    const evidence = hasSignals
      ? collectEvidence(source, code, cfg)
      : {findings: [], truncated: false};
    return {
      verdict: rules.length ? "suspicious" : "no heuristic match",
      rules: rules.map(rule => rule.id),
      explanations: rules.map(rule => rule.explanation),
      evidence: evidence.findings,
      evidenceTruncated: evidence.truncated,
      stats,
    };
  }

  return {DEFAULTS, RULES, analyze};
})();
