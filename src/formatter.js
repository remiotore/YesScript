"use strict";

globalThis.ScriptFormatter = (() => {
  function format(source) {
    let output = "";
    let indent = 0;
    let parens = 0;
    let brackets = 0;
    let quote = null;
    let lineComment = false;
    let blockComment = false;
    let lineStart = true;

    const trimLineEnd = () => {
      output = output.replace(/[ \t]+$/, "");
    };
    const newline = () => {
      trimLineEnd();
      if (!output.endsWith("\n")) output += "\n";
      lineStart = true;
    };
    const write = text => {
      if (lineStart && text.trim()) {
        output += "  ".repeat(Math.max(0, indent));
        lineStart = false;
      }
      output += text;
    };

    for (let i = 0; i < source.length; i++) {
      const char = source[i];
      const next = source[i + 1];

      if (lineComment) {
        write(char);
        if (char === "\n") {
          lineComment = false;
          lineStart = true;
        }
        continue;
      }
      if (blockComment) {
        write(char);
        if (char === "*" && next === "/") {
          write(next);
          i++;
          blockComment = false;
        }
        if (char === "\n") lineStart = true;
        continue;
      }
      if (quote) {
        write(char);
        if (char === "\\" && next) {
          write(next);
          i++;
        } else if (char === quote) {
          quote = null;
        }
        if (char === "\n") lineStart = true;
        continue;
      }

      if (char === "/" && next === "/") {
        write("//");
        i++;
        lineComment = true;
      } else if (char === "/" && next === "*") {
        write("/*");
        i++;
        blockComment = true;
      } else if (char === "'" || char === '"' || char === "`") {
        write(char);
        quote = char;
      } else if (char === "(") {
        parens++;
        write(char);
      } else if (char === ")") {
        parens = Math.max(0, parens - 1);
        write(char);
      } else if (char === "[") {
        brackets++;
        write(char);
      } else if (char === "]") {
        brackets = Math.max(0, brackets - 1);
        write(char);
      } else if (char === "{") {
        write(char);
        indent++;
        newline();
      } else if (char === "}") {
        indent = Math.max(0, indent - 1);
        if (!lineStart) newline();
        write(char);
        const rest = source.slice(i + 1).match(/^\s*(.)/)?.[1];
        if (rest && !";,)]}.".includes(rest)) newline();
      } else if (char === ";" && parens === 0) {
        write(char);
        newline();
      } else if (char === "," && parens === 0 && brackets === 0) {
        write(char);
        write(" ");
      } else if (char === "\n" || char === "\r") {
        newline();
      } else if (/\s/.test(char)) {
        if (!lineStart && !output.endsWith(" ")) write(" ");
      } else {
        write(char);
      }
    }

    return output.trim();
  }

  return {format};
})();
