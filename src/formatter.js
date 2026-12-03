"use strict";

globalThis.ScriptFormatter = (() => {
  function formatWithMap(source) {
    let output = "";
    const sourceMap = [];
    let indent = 0;
    let parens = 0;
    let brackets = 0;
    let quote = null;
    let lineComment = false;
    let blockComment = false;
    let lineStart = true;
    let regexAllowed = true;

    const trimLineEnd = () => {
      const previousLength = output.length;
      output = output.replace(/[ \t]+$/, "");
      sourceMap.length -= previousLength - output.length;
    };
    const newline = () => {
      trimLineEnd();
      if (!output.endsWith("\n")) {
        output += "\n";
        sourceMap.push(null);
      }
      lineStart = true;
    };
    const write = (text, sourceIndex = null) => {
      if (lineStart && text.trim()) {
        const indentation = "  ".repeat(Math.min(12, Math.max(0, indent)));
        output += indentation;
        for (let index = 0; index < indentation.length; index++) sourceMap.push(null);
        lineStart = false;
      }
      output += text;
      for (let offset = 0; offset < text.length; offset++) {
        sourceMap.push(sourceIndex === null ? null : sourceIndex + offset);
      }
    };

    for (let i = 0; i < source.length; i++) {
      const char = source[i];
      const next = source[i + 1];

      if (lineComment) {
        write(char, i);
        if (char === "\n") {
          lineComment = false;
          lineStart = true;
        }
        continue;
      }
      if (blockComment) {
        write(char, i);
        if (char === "*" && next === "/") {
          write(next, i + 1);
          i++;
          blockComment = false;
        }
        if (char === "\n") lineStart = true;
        continue;
      }
      if (quote) {
        write(char, i);
        if (char === "\\" && next) {
          write(next, i + 1);
          i++;
        } else if (char === quote) {
          quote = null;
          regexAllowed = false;
        }
        if (char === "\n") lineStart = true;
        continue;
      }

      if (char === "/" && next !== "/" && next !== "*" && regexAllowed) {
        let inClass = false;
        let escaped = false;
        let end = -1;
        for (let cursor = i + 1; cursor < source.length; cursor++) {
          const current = source[cursor];
          if (current === "\n" || current === "\r") break;
          if (escaped) {
            escaped = false;
          } else if (current === "\\") {
            escaped = true;
          } else if (current === "[" && !inClass) {
            inClass = true;
          } else if (current === "]" && inClass) {
            inClass = false;
          } else if (current === "/" && !inClass) {
            end = cursor + 1;
            while (/[a-z]/i.test(source[end] || "")) end++;
            break;
          }
        }
        if (end > 0) {
          write(source.slice(i, end), i);
          i = end - 1;
          regexAllowed = false;
          continue;
        }
      }

      if (char === "/" && next === "/") {
        write("//", i);
        i++;
        lineComment = true;
      } else if (char === "/" && next === "*") {
        write("/*", i);
        i++;
        blockComment = true;
      } else if (char === "'" || char === '"' || char === "`") {
        write(char, i);
        quote = char;
      } else if (/[A-Za-z_$]/.test(char)) {
        let end = i + 1;
        while (/[A-Za-z0-9_$]/.test(source[end] || "")) end++;
        const word = source.slice(i, end);
        write(word, i);
        regexAllowed = /^(?:return|throw|case|delete|void|typeof|new|in|of|yield|await|else|do)$/.test(word);
        i = end - 1;
      } else if (char === "(") {
        parens++;
        write(char, i);
        regexAllowed = true;
      } else if (char === ")") {
        parens = Math.max(0, parens - 1);
        write(char, i);
        regexAllowed = false;
      } else if (char === "[") {
        brackets++;
        write(char, i);
        regexAllowed = true;
      } else if (char === "]") {
        brackets = Math.max(0, brackets - 1);
        write(char, i);
        regexAllowed = false;
      } else if (char === "{") {
        write(char, i);
        indent++;
        newline();
        regexAllowed = true;
      } else if (char === "}") {
        indent = Math.max(0, indent - 1);
        if (!lineStart) newline();
        write(char, i);
        regexAllowed = false;
        const rest = source.slice(i + 1).match(/^\s*(.)/)?.[1];
        if (rest && !";,)]}.".includes(rest)) newline();
      } else if (char === ";" && parens === 0) {
        write(char, i);
        newline();
        regexAllowed = true;
      } else if (char === "," && parens === 0 && brackets === 0) {
        write(char, i);
        write(" ");
        regexAllowed = true;
      } else if (char === "\n" || char === "\r") {
        newline();
      } else if (/\s/.test(char)) {
        if (!lineStart && !output.endsWith(" ")) write(" ");
      } else {
        write(char, i);
        if (/[0-9]/.test(char) || char === ".") {
          regexAllowed = false;
        } else if (/[=,:!?&|+\-*%^~<>]/.test(char)) {
          regexAllowed = true;
        } else if (char === "/") {
          regexAllowed = true;
        }
      }
    }

    const start = output.length - output.trimStart().length;
    const code = output.trim();
    return {code, sourceMap:sourceMap.slice(start, start + code.length)};
  }

  function format(source) {
    return formatWithMap(source).code;
  }

  return {format, formatWithMap};
})();
