"use strict";

globalThis.ScriptInspector = (() => {
  const VERSION = 2;
  const DEFAULTS = Object.freeze({
    maxSize: 512 * 1024,
    minBase64Length: 64,
    minHexEscapes: 8,
    minConcatChain: 6,
    minPayloadRatio: 0.15,
  });

  const TESTS = Object.freeze([
    {id:"execution", label:"Execution sinks & timers", defaultEnabled:true},
    {id:"decoders", label:"Decoders & encoded payloads", defaultEnabled:true},
    {id:"injection", label:"Script and DOM injection", defaultEnabled:true},
    {id:"obfuscation", label:"Obfuscation & packer signatures", defaultEnabled:false},
    {id:"behavior", label:"Behavioral patterns", defaultEnabled:false},
  ]);
  const DEFAULT_TESTS = Object.freeze(TESTS.filter(test => test.defaultEnabled)
    .map(test => test.id));
  const SECURITY_LEVELS = Object.freeze({
    low: Object.freeze({
      label:"Low",
      description:"Fast checks for direct code execution.",
      tests:Object.freeze(["execution"]),
    }),
    medium: Object.freeze({
      label:"Medium",
      description:"Fast checks plus decoders and script injection.",
      tests:DEFAULT_TESTS,
    }),
    high: Object.freeze({
      label:"High",
      description:"Adds obfuscation and packer checks.",
      tests:Object.freeze(["execution","decoders","injection","obfuscation"]),
    }),
    paranoid: Object.freeze({
      label:"Paranoid",
      description:"Runs every available heuristic category.",
      tests:Object.freeze(["execution","decoders","injection","obfuscation","behavior"]),
    }),
  });
  const SECURITY_LEVEL_IDS = Object.freeze(Object.keys(SECURITY_LEVELS));

  function isSecurityLevel(level) {
    return typeof level === "string" && Object.hasOwn(SECURITY_LEVELS, level);
  }
  const TEST_IDS = new Set(TESTS.map(test => test.id));

  function isValidTests(tests) {
    return Array.isArray(tests) && tests.every(test =>
      typeof test === "string" && TEST_IDS.has(test)
    );
  }

  function normalizeTests(tests) {
    if (!Array.isArray(tests)) throw new TypeError("Analysis tests must be a list");
    if (!isValidTests(tests)) throw new Error("Unknown analysis test category");
    return [...new Set(tests)].sort();
  }

  function securityLevelForTests(tests) {
    const normalized = normalizeTests(tests);
    return SECURITY_LEVEL_IDS.find(level =>
      JSON.stringify([...SECURITY_LEVELS[level].tests].sort()) === JSON.stringify(normalized)
    ) || null;
  }

  const RX = {
    evalSink: /\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(/,
    computedEval: /\(\s*0\s*,\s*eval\s*\)\s*\(|\bReflect\.apply\s*\(\s*eval\s*,|\b(?:window|globalThis|self)\s*\[\s*(?:['"`]eval['"`]|['"`]ev['"`]\s*\+\s*['"`]al['"`])\s*\]|\bconstructor\s*\.\s*constructor\s*\(/i,
    timerSink: /\b(?:setTimeout|setInterval)\s*\(/,
    decoder: /\b(?:atob|decodeURIComponent|unescape|fromCharCode|base64_decode|Base64\.decode)\s*\(/i,
    hexEscape: /\\x[0-9a-fA-F]{2}/g,
    createScript: /\b(?:createElement\s*\(\s*['"`]script['"`]|HTMLScriptElement)\s*/i,
    domInsert: /\b(?:appendChild|insertBefore|replaceChild|append|insertAdjacentHTML)\s*\(/,
    srcAssign: /\.src\s*=(?!=)|\.setAttribute\s*\(\s*['"`]src['"`]/i,
    textAssign: /\.(?:text|textContent|innerHTML|outerHTML)\s*=(?!=)|document\.write\s*\(|insertAdjacentHTML\s*\(/i,
    blobScript: /\b(?:createObjectURL\s*\(\s*new\s+Blob|type\s*['"`]\s*:\s*['"`]text\/javascript)/i,
  };

  const PACKERS = [
    {id:"dean-edwards", rx:/eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]/i},
    {id:"javascript-obfuscator", rx:/_0x[a-f0-9]{4,6}\b/i},
    {id:"jsfuck", rx:/^[\s\[\]\(\)!+,.]+$/},
    {id:"aaencode", rx:/ﾟωﾟﾉ/},
    {id:"jjencode", rx:/\$=~\[\]|_=[+;]/},
    {id:"hieroglyphy", rx:/\(\s*!\s*\[\s*\]\s*\+\s*\[\s*\]\s*\)/},
  ];

  function count(rx, text) {
    const matches = text.match(rx);
    return matches ? matches.length : 0;
  }

  function entropy(s) {
    if (!s) return 0;
    const frequencies = new Map();
    for (const char of s) frequencies.set(char, (frequencies.get(char) || 0) + 1);
    let result = 0;
    for (const frequency of frequencies.values()) {
      const probability = frequency / s.length;
      result -= probability * Math.log2(probability);
    }
    return result;
  }

  function lineOffsets(source) {
    const offsets = [0];
    for (let i = 0; i < source.length; i++) {
      if (source.charCodeAt(i) === 10) offsets.push(i + 1);
    }
    return offsets;
  }

  function lineForIndex(index, offsets) {
    let low = 0;
    let high = offsets.length;
    while (low < high) {
      const middle = (low + high) >>> 1;
      if (offsets[middle] <= index) low = middle + 1;
      else high = middle;
    }
    return low;
  }

  function windowEvidence(source, index, matchedLabels, offsets, matchEnd) {
    const start = Math.max(0, index - 120);
    const end = Math.min(source.length, index + 120);
    const fullEnd = Math.min(source.length, index + 1200);
    return {
      line: lineForIndex(index, offsets),
      text: `${start ? "..." : ""}${source.slice(start, end)}${end < source.length ? "..." : ""}`,
      fullText: `${start ? "..." : ""}${source.slice(start, fullEnd)}${fullEnd < source.length ? "..." : ""}`,
      truncated: fullEnd < source.length,
      signals: matchedLabels,
      matches:[{start:index, end:matchEnd, signal:matchedLabels[0]}],
    };
  }

  function maskComments(source) {
    const chars = source.split("");
    let quote = null;
    let block = false;
    let line = false;
    let regexAllowed = true;
    for (let i = 0; i < chars.length; i++) {
      const char = chars[i];
      const next = chars[i + 1];
      if (line) {
        if (char === "\n") {
          line = false;
          regexAllowed = true;
        }
        else chars[i] = " ";
        continue;
      }
      if (block) {
        if (char === "*" && next === "/") {
          chars[i] = " ";
          chars[i + 1] = " ";
          block = false;
          i++;
        } else if (char !== "\n") {
          chars[i] = " ";
        }
        continue;
      }
      if (quote) {
        if (char === "\\" && next) i++;
        else if (char === quote) {
          quote = null;
          regexAllowed = false;
        }
        continue;
      }
      if (char === "/" && next === "/") {
        chars[i] = chars[i + 1] = " ";
        line = true;
        i++;
      } else if (char === "/" && next === "*") {
        chars[i] = chars[i + 1] = " ";
        block = true;
        i++;
      } else if (char === "/" && regexAllowed) {
        let inClass = false;
        let escaped = false;
        for (i++; i < chars.length; i++) {
          const current = chars[i];
          if (escaped) {
            escaped = false;
          } else if (current === "\\") {
            escaped = true;
          } else if (current === "[" && !inClass) {
            inClass = true;
          } else if (current === "]" && inClass) {
            inClass = false;
          } else if (current === "/" && !inClass) {
            while (/[a-z]/i.test(chars[i + 1] || "")) i++;
            break;
          } else if (current === "\n" || current === "\r") {
            i--;
            break;
          }
        }
        regexAllowed = false;
      } else if (char === "'" || char === '"' || char === "`") {
        quote = char;
      } else if (/[A-Za-z_$]/.test(char)) {
        let end = i + 1;
        while (/[A-Za-z0-9_$]/.test(chars[end] || "")) end++;
        const word = source.slice(i, end);
        regexAllowed = /^(?:return|throw|case|delete|void|typeof|instanceof|in|of|yield|await|else|do)$/.test(word);
        i = end - 1;
      } else if (/[0-9]/.test(char)) {
        while (/[\w.]/.test(chars[i + 1] || "")) i++;
        regexAllowed = false;
      } else if (/[)\]}]/.test(char) || char === ".") {
        regexAllowed = false;
      } else if (/[([{,:;!?=+\-*%&|^~<>]/.test(char)) {
        regexAllowed = true;
      } else if (char === "/") {
        regexAllowed = true;
      }
    }
    return chars.join("");
  }

  function collectEvidence(source, code, cfg, selectedTests, offsets) {
    const patterns = [
      {label:"eval/Function", tests:["execution"], rx:/\b(?:eval\s*\(|new\s+Function\s*\(|Function\s*\(|Reflect\.apply\s*\(|constructor\s*\.\s*constructor\s*\(|(?:window|globalThis|self)\s*\[)/g},
      {label:"string timer", tests:["execution"], rx:/\b(?:setTimeout|setInterval)\s*\.(?:call|apply)\s*\(|\b(?:setTimeout|setInterval)\s*\(\s*['"`]/g},
      {label:"decoder", tests:["decoders"], rx:RX.decoder},
      {label:"Base64 literal", tests:["decoders"], rx:new RegExp(
        `['"\`][A-Za-z0-9+/=]{${cfg.minBase64Length},}['"\`]`, "g")},
      {label:"hex escapes", tests:["decoders"], rx:RX.hexEscape},
      {label:"script creation", tests:["injection"], rx:RX.createScript},
      {label:"DOM insertion", tests:["injection"], rx:RX.domInsert},
      {label:"script src", tests:["injection"], rx:RX.srcAssign},
      {label:"script text", tests:["injection"], rx:RX.textAssign},
      {label:"blob script", tests:["injection"], rx:RX.blobScript},
      {label:"worker/service worker", tests:["behavior"], rx:/\b(?:new\s+Worker|importScripts|navigator\.serviceWorker\.register)\s*\(/g},
      {label:"cookie exfiltration", tests:["behavior"], rx:/\bdocument\.cookie\b/g},
      {label:"with statement", tests:["obfuscation"], rx:/\bwith\s*\(/g},
      {label:"anti-devtools", tests:["behavior"], rx:/\bdebugger\b|\bperformance\.now\s*\(/g},
      {label:"crypto miner", tests:["behavior"], rx:/\bWebAssembly\.instantiate\b|crypto\.subtle\.digest/g},
    ];
    const findings = [];
    for (const {label, tests, rx:pattern} of patterns) {
      if (!tests.some(test => selectedTests.includes(test))) continue;
      const flags = pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`;
      const matcher = new RegExp(pattern.source, flags);
      let match;
      while ((match = matcher.exec(code))) {
        if (findings.length >= 30) return {findings, truncated: true};
        const existing = findings.find(item =>
          item.line === lineForIndex(match.index, offsets) &&
          item.signals.includes(label)
        );
        if (existing) {
          existing.matches.push({
            start:match.index,
            end:match.index + match[0].length,
            signal:label,
          });
          continue;
        }
        const near = windowEvidence(source, match.index, [label], offsets,
          match.index + match[0].length);
        const sameLine = findings.find(item => item.line === near.line);
        if (sameLine) {
          if (!sameLine.signals.includes(label)) sameLine.signals.push(label);
          sameLine.matches.push(...near.matches);
        } else {
          findings.push(near);
        }
        if (!match[0].length) matcher.lastIndex++;
      }
    }
    return {findings, truncated: false};
  }

  const RULES = [
    {
      id: "dynamic-execution", tests:["execution"], weight: 0.20,
      explanation: "dynamic code execution sink",
      detect: code => RX.evalSink.test(code) || RX.computedEval.test(code),
    },
    {
      id: "string-timer", tests:["execution"], weight: 0.20,
      explanation: "timer scheduled from a string or dynamic call",
      detect: code => /\b(?:setTimeout|setInterval)\s*\.\s*(?:call|apply)\s*\(/.test(code) ||
        /\b(?:setTimeout|setInterval)\s*\(\s*['"`]/.test(code),
    },
    {
      id: "eval-decoder", tests:["decoders"], weight: 0.35,
      explanation: "eval/Function plus decoder or encoded payload",
      detect: (code, s, cfg) => (RX.evalSink.test(code) || RX.computedEval.test(code)) &&
        (RX.decoder.test(code) || s.base64Strings > 0 || s.hexCount >= cfg.minHexEscapes),
    },
    {
      id: "timer-string", tests:["decoders"], weight: 0.30,
      explanation: "string-based timer plus encoded payload or decoder",
      detect: (code, s, cfg) => RX.timerSink.test(code) &&
        (RX.decoder.test(code) || s.base64Strings > 0 || s.hexCount >= cfg.minHexEscapes),
    },
    {
      id: "script-injection", tests:["injection"], weight: 0.45,
      explanation: "dynamic script creation or HTML insertion with script source",
      detect: (code, s, cfg) => RX.createScript.test(code) && RX.domInsert.test(code) &&
        (RX.srcAssign.test(code) || RX.textAssign.test(code)),
    },
    {
      id: "computed-src", tests:["injection","decoders"], weight: 0.35,
      explanation: "computed script source plus decoding or concatenation",
      detect: (code, s, cfg) => RX.srcAssign.test(code) &&
        (RX.decoder.test(code) || s.concatChains > 0 || s.hexCount >= cfg.minHexEscapes),
    },
    {
      id: "hex-payload", tests:["decoders"], weight: 0.30,
      explanation: "dense hexadecimal payload plus eval or decoder",
      detect: (code, s, cfg) => s.hexCount >= cfg.minHexEscapes &&
        s.hexRatio >= cfg.minPayloadRatio && (RX.evalSink.test(code) || RX.decoder.test(code)),
    },
    {
      id: "base64-payload", tests:["decoders"], weight: 0.30,
      explanation: "long Base64 literal with executable or script behavior",
      detect: (code, s) => s.base64Strings > 0 &&
        (RX.decoder.test(code) || RX.evalSink.test(code) || RX.timerSink.test(code)),
    },
    {
      id: "concat-payload", tests:["decoders"], weight: 0.25,
      explanation: "long string concatenation feeding executable or script behavior",
      detect: (code, s) => s.concatChains > 0 &&
        (RX.evalSink.test(code) || RX.decoder.test(code) || RX.srcAssign.test(code)),
    },
    {
      id: "packer-signature", tests:["obfuscation"], weight: 0.55,
      explanation: "known JavaScript packer or obfuscator signature",
      detect: code => PACKERS.some(packer => packer.rx.test(code)),
    },
    {
      id: "high-entropy-obfuscation", tests:["obfuscation"], weight: 0.25,
      explanation: "high-entropy identifiers or strings combined with code execution",
      detect: (code, s) => (s.maxIdentifierEntropy > 3.2 || s.maxStringEntropy > 4.5) &&
        (RX.evalSink.test(code) || RX.computedEval.test(code)),
    },
    {
      id: "document-injection", tests:["injection"], weight: 0.40,
      explanation: "document or DOM HTML insertion that may introduce script content",
      detect: code => /\bdocument\.write\s*\(/i.test(code) ||
        /\binsertAdjacentHTML\s*\(/i.test(code) ||
        /\binnerHTML\s*=\s*[^;\n]*<(?:script|iframe)/i.test(code),
    },
    {
      id: "blob-worker", tests:["behavior"], weight: 0.35,
      explanation: "Dynamic Worker or service-worker loading",
      detect: code => /\b(?:new\s+Worker|importScripts|navigator\.serviceWorker\.register)\s*\(/i.test(code),
    },
    {
      id: "blob-script", tests:["injection"], weight: 0.35,
      explanation: "Blob-backed JavaScript execution",
      detect: code => RX.blobScript.test(code),
    },
    {
      id: "exfiltration-behavior", tests:["behavior"], weight: 0.45,
      explanation: "cookie access combined with outbound network activity",
      detect: code => /\bdocument\.cookie\b/i.test(code) &&
        /\b(?:fetch|XMLHttpRequest|sendBeacon|WebSocket)\b/i.test(code),
    },
    {
      id: "keylogger-behavior", tests:["behavior"], weight: 0.40,
      explanation: "keyboard event capture combined with network activity",
      detect: code => /addEventListener\s*\(\s*['"`](?:keydown|keyup|keypress)/i.test(code) &&
        /\b(?:fetch|XMLHttpRequest|sendBeacon|WebSocket)\b/i.test(code),
    },
    {
      id: "anti-analysis", tests:["behavior","obfuscation"], weight: 0.30,
      explanation: "anti-debugging or obfuscator control-flow pattern",
      detect: code => /\bdebugger\b/i.test(code) || /\bwith\s*\(/i.test(code) ||
        /\bperformance\.now\s*\(/i.test(code),
    },
  ];

  function analyze(source, options = {}) {
    const cfg = {...DEFAULTS, ...options};
    const selectedTests = normalizeTests(cfg.tests || DEFAULT_TESTS);
    if (typeof source !== "string") throw new TypeError("Script source must be text");
    if (source.length > cfg.maxSize) {
      return {version:VERSION, verdict:"skipped", reason:"too-large", severity:"medium", score:0,
        stats:null, rules:[], explanations:[], evidence:[], evidenceTruncated:false,
        context:{minified:false,size:source.length,entropy:{idents:0,strings:0}}};
    }
    const code = maskComments(source);
    const offsets = lineOffsets(source);
    const useExecution = selectedTests.includes("execution");
    const useDecoders = selectedTests.includes("decoders");
    const useInjection = selectedTests.includes("injection");
    const useObfuscation = selectedTests.includes("obfuscation");
    const identifiers = useObfuscation ? code.match(/[A-Za-z_$][\w$]{2,}/g) || [] : [];
    const strings = useObfuscation ? code.match(/(['"`])(?:\\.|(?!\1)[^\\])*\1/g) || [] : [];
    const maxIdentifierEntropy = useObfuscation ? Math.max(0, ...identifiers.map(entropy)) : 0;
    const maxStringEntropy = useObfuscation ? Math.max(0, ...strings.map(value => entropy(value.slice(1,-1)))) : 0;
    const base64Strings = useDecoders ? count(
      new RegExp(`['"\`][A-Za-z0-9+/=]{${cfg.minBase64Length},}['"\`]`, "g"), code) : 0;
    const hexCount = useDecoders ? count(RX.hexEscape, code) : 0;
    const concatChains = useDecoders ? count(new RegExp(
      `(['"\`][^'"\`]{0,120}['"\`]\\s*\\+\\s*){${cfg.minConcatChain},}`, "g"), code) : 0;
    const stats = {
      size: source.length,
      evalSinks: useExecution ? count(/\beval\s*\(|\b(?:new\s+)?Function\s*\(/g, code) : 0,
      timerSinks: useExecution ? count(/\b(?:setTimeout|setInterval)\s*\(/g, code) : 0,
      decoderCalls: useDecoders ? count(/\b(?:atob|decodeURIComponent|unescape|fromCharCode|base64_decode)\s*\(/gi, code) : 0,
      hexCount,
      base64Strings,
      concatChains,
      scriptCreations: useInjection ? count(RX.createScript, code) : 0,
      domInsertions: useInjection ? count(RX.domInsert, code) : 0,
      srcAssignments: useInjection ? count(RX.srcAssign, code) : 0,
      textAssignments: useInjection ? count(RX.textAssign, code) : 0,
      maxIdentifierEntropy,
      maxStringEntropy,
      minified: source.split(/\r?\n/).length <= 1 && source.length > 500,
      packers: useObfuscation ? PACKERS.filter(packer => packer.rx.test(code)).map(packer => packer.id) : [],
    };
    stats.hexRatio = stats.size ? stats.hexCount * 4 / stats.size : 0;
    const matched = RULES.filter(rule =>
      rule.tests.every(test => selectedTests.includes(test)) &&
      rule.detect(code, stats, cfg)
    );
    const evidence = collectEvidence(source, code, cfg, selectedTests, offsets);
    const score = Math.min(1, matched.reduce((sum, rule) => sum + rule.weight, 0));
    const severity = score >= 0.75 ? "critical" : score >= 0.5 ? "high" :
      score >= 0.25 ? "medium" : matched.length ? "low" : "none";
    return {
      version:VERSION,
      verdict: matched.length ? "suspicious" : "no heuristic match",
      severity,
      score: Number(score.toFixed(2)),
      rules: matched.map(rule => rule.id),
      ruleDetails: matched.map(rule => ({id:rule.id, weight:rule.weight, explanation:rule.explanation})),
      explanations: matched.map(rule => rule.explanation),
      evidence: evidence.findings,
      evidenceTruncated: evidence.truncated,
      stats,
      tests: selectedTests,
      context: {
        minified: stats.minified,
        size: source.length,
        entropy:{idents:maxIdentifierEntropy,strings:maxStringEntropy},
      },
    };
  }

  return {
    VERSION, DEFAULTS, TESTS, DEFAULT_TESTS, SECURITY_LEVELS, SECURITY_LEVEL_IDS,
    isSecurityLevel,
    isValidTests, normalizeTests, securityLevelForTests, RULES, PACKERS, entropy,
    analyze,
  };
})();
