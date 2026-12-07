// The incident report is Markdown, and it quotes the network: addresses,
// operations, the operator's notes. So it is drawn the way everything else
// here is, as elements holding text, never by handing a string to the HTML
// parser. Only what the report writer emits is understood: headings,
// paragraphs, lists and task lists, tables, rules, `code`, **bold**, _emphasis_.

import { h } from "./dom.js";

const INLINE = /(`[^`]+`|\*\*[^*]+\*\*|(?<![A-Za-z0-9])_[^_]+_(?![A-Za-z0-9]))/;

export function inline(text) {
  return text.split(INLINE).filter(Boolean).map((part) => {
    if (part.startsWith("`") && part.endsWith("`") && part.length > 1) return h("code", {}, part.slice(1, -1));
    if (part.startsWith("**") && part.endsWith("**") && part.length > 3) return h("strong", {}, part.slice(2, -2));
    if (part.startsWith("_") && part.endsWith("_") && part.length > 2) return h("em", {}, part.slice(1, -1));
    return part;
  });
}

function cells(line) {
  return line.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((cell) => cell.trim());
}

function tableFrom(lines) {
  const [head, rule, ...body] = lines;
  const align = cells(rule).map((cell) => (cell.endsWith(":") ? "num" : ""));
  return h("div", { class: "table-wrap" }, h("table", {},
    h("thead", {}, h("tr", {}, cells(head).map((cell, i) => h("th", { scope: "col", class: align[i] }, inline(cell))))),
    h("tbody", {}, body.map((line) => h("tr", {}, cells(line).map((cell, i) => h("td", { class: align[i] }, inline(cell))))))));
}

export function renderMarkdown(text) {
  const out = [];
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      i += 1;
      continue;
    }
    const heading = /^(#{1,4})\s+(.*)$/.exec(line);
    if (heading) {
      out.push(h(`h${heading[1].length}`, {}, inline(heading[2])));
      i += 1;
      continue;
    }
    if (/^\s*(-{3,}|\*{3,})\s*$/.test(line)) {
      out.push(h("hr"));
      i += 1;
      continue;
    }
    if (line.trim().startsWith("|") && /^\s*\|?\s*:?-{3,}/.test(lines[i + 1] ?? "")) {
      const block = [];
      while (i < lines.length && lines[i].trim().startsWith("|")) block.push(lines[i++]);
      out.push(tableFrom(block));
      continue;
    }
    if (/^\s*[-*]\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        const item = lines[i].replace(/^\s*[-*]\s+/, "");
        const task = /^\[( |x|X)\]\s+(.*)$/.exec(item);
        items.push(task
          ? h("li", { class: "task" }, h("span", { class: "box", "aria-hidden": "true" }, task[1] === " " ? "☐" : "☑"),
            h("span", { class: "visually-hidden" }, task[1] === " " ? "To do: " : "Done: "), inline(task[2]))
          : h("li", {}, inline(item)));
        i += 1;
      }
      out.push(h("ul", {}, items));
      continue;
    }
    const paragraph = [];
    while (i < lines.length && lines[i].trim() && !/^(#{1,4}\s|\s*[-*]\s|\s*\||\s*-{3,}\s*$)/.test(lines[i])) paragraph.push(lines[i++]);
    if (!paragraph.length) paragraph.push(lines[i++]);
    // The report puts one fact on each line ("Generated: ...", "Traffic reviewed: ..."): keep the breaks.
    out.push(h("p", {}, paragraph.flatMap((text, n) => (n ? [h("br"), ...inline(text)] : inline(text)))));
  }
  return h("article", { class: "report" }, out);
}
