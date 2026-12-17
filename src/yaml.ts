/**
 * Minimal YAML subset parser for GitHub Actions workflow files.
 *
 * Zero dependencies is a design goal, so cireach ships its own parser
 * for the YAML shapes real workflows use: block mappings, block
 * sequences, flow mappings/sequences, quoted and plain scalars, and
 * literal/folded block scalars. Constructs outside that subset
 * (anchors, aliases, merge keys, tags) raise YamlUnsupported so the
 * caller can report UNKNOWN instead of guessing.
 */

export class YamlUnsupported extends Error {
  line: number;
  constructor(message: string, line: number) {
    super(message);
    this.line = line;
  }
}

export type YamlValue =
  string | number | boolean | null | YamlValue[] | { [key: string]: YamlValue };

interface Line {
  indent: number;
  text: string;
  raw: string;
  no: number;
}

function stripComment(text: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && text[i - 1] !== "\\")
      inDouble = !inDouble;
    else if (
      ch === "#" &&
      !inSingle &&
      !inDouble &&
      (i === 0 || text[i - 1] === " " || text[i - 1] === "\t")
    ) {
      return text.slice(0, i).replace(/\s+$/, "");
    }
  }
  return text.replace(/\s+$/, "");
}

function toLines(source: string): Line[] {
  const out: Line[] = [];
  const rawLines = source.split(/\r?\n/);
  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i] ?? "";
    if (/^\s*$/.test(raw)) continue;
    if (/^\s*#/.test(raw)) continue;
    if (/^---\s*$/.test(raw) || /^\.\.\.\s*$/.test(raw)) continue;
    const indent = raw.length - raw.replace(/^ +/, "").length;
    if (raw.slice(0, indent + 1).includes("\t")) {
      throw new YamlUnsupported("tab indentation is not supported", i + 1);
    }
    out.push({ indent, text: stripComment(raw.slice(indent)), raw, no: i + 1 });
  }
  return out;
}

/** Split "key: value" at the first top-level colon. Returns null if none. */
function splitKey(text: string): { key: string; rest: string } | null {
  let inSingle = false;
  let inDouble = false;
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && text[i - 1] !== "\\")
      inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === "[" || ch === "{") depth++;
      else if (ch === "]" || ch === "}") depth--;
      else if (
        ch === ":" &&
        depth === 0 &&
        (i + 1 === text.length || text[i + 1] === " ")
      ) {
        const key = unquote(text.slice(0, i).trim());
        return { key, rest: text.slice(i + 1).trim() };
      }
    }
  }
  return null;
}

function unquote(text: string): string {
  if (text.length >= 2 && text.startsWith('"') && text.endsWith('"')) {
    try {
      return JSON.parse(text) as string;
    } catch {
      return text.slice(1, -1);
    }
  }
  if (text.length >= 2 && text.startsWith("'") && text.endsWith("'")) {
    return text.slice(1, -1).replace(/''/g, "'");
  }
  return text;
}

function parseScalar(text: string, lineNo: number): YamlValue {
  const t = text.trim();
  if (t === "" || t === "~" || t === "null" || t === "Null" || t === "NULL")
    return null;
  if (t === "true" || t === "True" || t === "TRUE") return true;
  if (t === "false" || t === "False" || t === "FALSE") return false;
  if (/^-?\d+$/.test(t)) return Number(t);
  if (/^-?\d+\.\d+$/.test(t)) return Number(t);
  if (t.startsWith("[") && t.endsWith("]")) return parseFlowSeq(t, lineNo);
  if (t.startsWith("{") && t.endsWith("}")) return parseFlowMap(t, lineNo);
  if (/^[&*!]/.test(t) || t === "<<") {
    throw new YamlUnsupported(
      `unsupported YAML construct near "${t.slice(0, 24)}"`,
      lineNo,
    );
  }
  return unquote(t);
}

function splitFlow(inner: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let start = 0;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && inner[i - 1] !== "\\")
      inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === "[" || ch === "{") depth++;
      else if (ch === "]" || ch === "}") depth--;
      else if (ch === "," && depth === 0) {
        parts.push(inner.slice(start, i));
        start = i + 1;
      }
    }
  }
  const tail = inner.slice(start).trim();
  if (tail !== "") parts.push(tail);
  return parts.map((p) => p.trim()).filter((p) => p !== "");
}

function parseFlowSeq(text: string, lineNo: number): YamlValue[] {
  return splitFlow(text.slice(1, -1)).map((p) => parseScalar(p, lineNo));
}

function parseFlowMap(
  text: string,
  lineNo: number,
): { [key: string]: YamlValue } {
  const out: { [key: string]: YamlValue } = {};
  for (const part of splitFlow(text.slice(1, -1))) {
    const kv = splitKey(part);
    if (!kv) throw new YamlUnsupported("bad flow mapping entry", lineNo);
    out[kv.key] = kv.rest === "" ? null : parseScalar(kv.rest, lineNo);
  }
  return out;
}

class Parser {
  private lines: Line[];
  private pos = 0;
  private rawLines: string[];

  constructor(source: string) {
    this.lines = toLines(source);
    this.rawLines = source.split(/\r?\n/);
  }

  parse(): YamlValue {
    if (this.lines.length === 0) return null;
    const value = this.parseBlock(this.lines[0]?.indent ?? 0);
    return value;
  }

  private peek(): Line | undefined {
    return this.lines[this.pos];
  }

  private parseBlock(indent: number): YamlValue {
    const first = this.peek();
    if (!first || first.indent < indent) return null;
    if (first.text === "-" || first.text.startsWith("- ")) {
      return this.parseSeq(first.indent);
    }
    if (splitKey(first.text)) {
      return this.parseMap(first.indent);
    }
    // Plain scalar block (possibly folded over following lines).
    this.pos++;
    let text = first.text;
    while (this.peek() && (this.peek()?.indent ?? 0) > indent) {
      text += " " + (this.peek()?.text ?? "");
      this.pos++;
    }
    return parseScalar(text, first.no);
  }

  private parseSeq(indent: number): YamlValue[] {
    const out: YamlValue[] = [];
    for (;;) {
      const line = this.peek();
      if (!line || line.indent !== indent) break;
      if (!(line.text === "-" || line.text.startsWith("- "))) break;
      const rest = line.text === "-" ? "" : line.text.slice(2).trim();
      const itemIndent = indent + 2;
      if (rest === "") {
        this.pos++;
        const next = this.peek();
        out.push(
          next && next.indent > indent ? this.parseBlock(next.indent) : null,
        );
      } else if (splitKey(rest)) {
        // "- key: value" opens a mapping whose keys align at itemIndent.
        this.lines[this.pos] = {
          indent: itemIndent,
          text: rest,
          raw: line.raw,
          no: line.no,
        };
        out.push(this.parseMap(itemIndent));
      } else {
        this.pos++;
        let text = rest;
        while (this.peek() && (this.peek()?.indent ?? 0) > indent) {
          text += " " + (this.peek()?.text ?? "");
          this.pos++;
        }
        out.push(parseScalar(text, line.no));
      }
    }
    return out;
  }

  private parseMap(indent: number): { [key: string]: YamlValue } {
    const out: { [key: string]: YamlValue } = {};
    for (;;) {
      const line = this.peek();
      if (!line || line.indent !== indent) break;
      const kv = splitKey(line.text);
      if (!kv) break;
      if (kv.key === "<<") {
        throw new YamlUnsupported("merge keys are not supported", line.no);
      }
      this.pos++;
      if (kv.rest === "") {
        const next = this.peek();
        if (next && next.indent > indent) {
          out[kv.key] = this.parseBlock(next.indent);
        } else if (
          next &&
          next.indent === indent &&
          (next.text === "-" || next.text.startsWith("- "))
        ) {
          // Sequence at the same indent as its parent key (valid YAML).
          out[kv.key] = this.parseSeq(indent);
        } else {
          out[kv.key] = null;
        }
      } else if (/^[|>][+-]?\d*$/.test(kv.rest)) {
        out[kv.key] = this.parseBlockScalar(line, indent, kv.rest);
      } else {
        let text = kv.rest;
        // Folded plain scalar continuation lines.
        while (
          this.peek() &&
          (this.peek()?.indent ?? 0) > indent &&
          !splitKey(this.peek()?.text ?? "")
        ) {
          text += " " + (this.peek()?.text ?? "");
          this.pos++;
        }
        out[kv.key] = parseScalar(text, line.no);
      }
    }
    return out;
  }

  private parseBlockScalar(
    header: Line,
    parentIndent: number,
    style: string,
  ): string {
    const folded = style.startsWith(">");
    const collected: string[] = [];
    let blockIndent: number | null = null;
    // Walk the raw lines after the header so blank lines and comment
    // lines inside the script survive, then resync the logical cursor.
    let i = header.no; // 0-based index of the line after the header
    for (; i < this.rawLines.length; i++) {
      const raw = this.rawLines[i] ?? "";
      if (/^\s*$/.test(raw)) {
        collected.push("");
        continue;
      }
      const indent = raw.length - raw.replace(/^ +/, "").length;
      if (blockIndent === null) {
        if (indent <= parentIndent) break;
        blockIndent = indent;
      }
      if (indent < blockIndent) break;
      collected.push(raw.slice(blockIndent));
    }
    while (collected.length > 0 && collected[collected.length - 1] === "") {
      collected.pop();
    }
    // Advance the logical cursor past every line consumed above.
    while (this.peek() && (this.peek()?.no ?? 0) <= i) this.pos++;
    return folded ? collected.join(" ") : collected.join("\n");
  }
}

export function parseYaml(source: string): YamlValue {
  return new Parser(source).parse();
}

export function asMap(
  value: YamlValue | undefined,
): { [key: string]: YamlValue } | null {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value;
  }
  return null;
}

export function asList(value: YamlValue | undefined): YamlValue[] {
  return Array.isArray(value) ? value : [];
}

export function asString(value: YamlValue | undefined): string | null {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  return null;
}
