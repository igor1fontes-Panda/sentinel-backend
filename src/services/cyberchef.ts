import crypto from "node:crypto";

// Safe, self-contained subset of CyberChef operations.
// Idea and operation names follow gchq/CyberChef (Apache-2.0, Crown Copyright).
// No third-party package is loaded and no arbitrary recipe code can run.

export interface CyberChefOperationInfo {
  id: string;
  name: string;
  description: string;
}

export const CYBERCHEF_OPERATIONS: CyberChefOperationInfo[] = [
  { id: "from_base64", name: "From Base64", description: "Decode Base64 or URL-safe Base64 text to UTF-8." },
  { id: "to_base64", name: "To Base64", description: "Encode UTF-8 text as Base64." },
  { id: "from_hex", name: "From Hex", description: "Decode hex bytes to UTF-8 text." },
  { id: "to_hex", name: "To Hex", description: "Encode UTF-8 text as lowercase hex bytes." },
  { id: "from_hexdump", name: "From Hexdump", description: "Read a classic offset/hex/ASCII hexdump back to text." },
  { id: "to_hexdump", name: "To Hexdump", description: "Show UTF-8 bytes as a classic offset/hex/ASCII hexdump." },
  { id: "url_encode", name: "URL Encode", description: "Percent-encode text for URLs." },
  { id: "url_decode", name: "URL Decode", description: "Decode percent-encoded URL text." },
  { id: "html_encode", name: "HTML Entity Encode", description: "Escape &, <, >, quotes and apostrophe as HTML entities." },
  { id: "html_decode", name: "HTML Entity Decode", description: "Decode common named and numeric HTML entities." },
  { id: "rot13", name: "ROT13", description: "Rotate ASCII letters by 13 places." },
  { id: "to_upper", name: "To Upper case", description: "Convert text to upper case." },
  { id: "to_lower", name: "To Lower case", description: "Convert text to lower case." },
  { id: "sha256", name: "SHA-256", description: "Compute the SHA-256 hex digest of the input bytes." },
  { id: "sha1", name: "SHA-1", description: "Compute the SHA-1 hex digest of the input bytes." },
  { id: "md5", name: "MD5", description: "Compute the MD5 hex digest of the input bytes." },
  { id: "parse_json", name: "JSON Beautify", description: "Parse JSON and print it with 2-space indentation." },
  { id: "detect_encoding", name: "Detect Encoding", description: "Try common decodings and report honest matches." },
];

const OP_IDS = new Set(CYBERCHEF_OPERATIONS.map((o) => o.id));

export function cyberchefStatus() {
  return {
    available: true,
    command: "built-in",
    version: "CyberChef-compatible safe operations 1.0 (gchq/CyberChef idea, Apache-2.0)",
    detail: "Runs in the backend without extra packages. Allowlisted operations only.",
  };
}

export function listCyberChefOperations(): CyberChefOperationInfo[] {
  return CYBERCHEF_OPERATIONS.map((o) => ({ ...o }));
}

export function validateCyberChefRecipe(
  recipe: unknown,
  maxSteps = 8,
): { ok: boolean; ops?: string[]; reason?: string } {
  if (!Array.isArray(recipe)) return { ok: false, reason: "Recipe must be a list of operations" };
  if (recipe.length < 1) return { ok: false, reason: "Recipe needs at least one operation" };
  if (recipe.length > maxSteps) return { ok: false, reason: `Recipe has too many steps (max ${maxSteps})` };
  const ops: string[] = [];
  for (const step of recipe) {
    const raw =
      typeof step === "string"
        ? step
        : step && typeof step === "object" && typeof (step as { op?: unknown }).op === "string"
          ? (step as { op: string }).op
          : "";
    const op = raw.trim();
    if (!op) return { ok: false, reason: "Recipe step is empty" };
    if (op.length > 40) return { ok: false, reason: "Operation name is too long" };
    if (!OP_IDS.has(op)) {
      return { ok: false, reason: `Operation is not allowed: ${op}. Use only the listed CyberChef operations.` };
    }
    ops.push(op);
  }
  return { ok: true, ops };
}

function htmlEncode(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function htmlDecode(input: string): string {
  return input
    .replace(/&#x([0-9a-fA-F]+);/g, (m, hex: string) => {
      const cp = parseInt(hex, 16);
      return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    })
    .replace(/&#(\d+);/g, (m, dec: string) => {
      const cp = parseInt(dec, 10);
      return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    })
    .replace(/&(amp|lt|gt|quot|apos);/g, (_m, name: string) => {
      const map: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
      return map[name] ?? _m;
    });
}

function rot13(input: string): string {
  return input.replace(/[A-Za-z]/g, (ch) => {
    const base = ch <= "Z" ? 65 : 97;
    return String.fromCharCode(((ch.charCodeAt(0) - base + 13) % 26) + base);
  });
}

function fromBase64(input: string): string {
  const s = input.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (!s) return "";
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s)) throw new Error("Input is not valid Base64");
  return Buffer.from(s, "base64").toString("utf8");
}

function fromHex(input: string): string {
  const s = input.replace(/\s+/g, "");
  if (!s) return "";
  if (s.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(s)) throw new Error("Input is not valid hex");
  return Buffer.from(s, "hex").toString("utf8");
}

function toHexdump(input: string): string {
  const buf = Buffer.from(input, "utf8");
  if (!buf.length) return "";
  const lines: string[] = [];
  for (let off = 0; off < buf.length; off += 16) {
    const chunk = buf.subarray(off, off + 16);
    const hex = Array.from(chunk)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(" ");
    const ascii = Array.from(chunk)
      .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : "."))
      .join("");
    lines.push(`${off.toString(16).padStart(8, "0")}  ${hex.padEnd(47, " ")}  |${ascii}|`);
  }
  return lines.join("\n");
}

function fromHexdump(input: string): string {
  const bytes: number[] = [];
  for (const line of input.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const m = /^\s*[0-9a-fA-F]{4,16}(?::|\s)\s+(.*)$/.exec(line);
    let rest = m ? m[1] : line;
    const bar = rest.indexOf("|");
    if (bar >= 0) rest = rest.slice(0, bar);
    for (const tok of rest.trim().split(/\s+/)) {
      if (/^[0-9a-fA-F]{2}$/.test(tok)) bytes.push(parseInt(tok, 16));
    }
  }
  if (!bytes.length && input.trim()) throw new Error("No hex bytes found in the hexdump");
  return Buffer.from(bytes).toString("utf8");
}

function parseJson(input: string): string {
  try {
    return JSON.stringify(JSON.parse(input), null, 2);
  } catch {
    throw new Error("Input is not valid JSON");
  }
}

function mostlyPrintable(text: string): boolean {
  if (!text) return false;
  let good = 0;
  for (const ch of text) {
    const code = ch.codePointAt(0) ?? 0;
    if (ch === "\uFFFD") return false;
    if (code === 9 || code === 10 || code === 13 || code >= 32) good++;
  }
  return good / text.length >= 0.85;
}

function preview(text: string): string {
  return JSON.stringify(text.length > 120 ? text.slice(0, 120) + "..." : text);
}

function detectEncoding(input: string): string {
  if (!input) return "Input is empty.";
  const found: string[] = [];
  const flat = input.replace(/\s+/g, "");
  if (flat.length >= 4 && flat.length % 4 === 0 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(flat)) {
    try {
      const d = fromBase64(flat);
      if (d && d !== input && mostlyPrintable(d)) found.push(`Base64 -> ${preview(d)}`);
    } catch {
      // not Base64
    }
  }
  if (flat.length >= 2 && flat.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(flat)) {
    try {
      const d = fromHex(flat);
      if (d && d !== input && mostlyPrintable(d)) found.push(`Hex -> ${preview(d)}`);
    } catch {
      // not hex
    }
  }
  if (/%[0-9A-Fa-f]{2}/.test(input)) {
    try {
      const d = decodeURIComponent(input);
      if (d !== input) found.push(`URL -> ${preview(d)}`);
    } catch {
      // not valid URL encoding
    }
  }
  if (/&(amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);/.test(input)) {
    const d = htmlDecode(input);
    if (d !== input) found.push(`HTML entities -> ${preview(d)}`);
  }
  return found.length
    ? "Possible encodings:\n" + found.join("\n")
    : "No common encoding (Base64, Hex, URL, HTML entities) matched.";
}

function applyOperation(op: string, input: string): string {
  switch (op) {
    case "from_base64":
      return fromBase64(input);
    case "to_base64":
      return Buffer.from(input, "utf8").toString("base64");
    case "from_hex":
      return fromHex(input);
    case "to_hex":
      return Buffer.from(input, "utf8").toString("hex");
    case "from_hexdump":
      return fromHexdump(input);
    case "to_hexdump":
      return toHexdump(input);
    case "url_encode":
      return encodeURIComponent(input);
    case "url_decode":
      try {
        return decodeURIComponent(input);
      } catch {
        throw new Error("Input is not valid URL-encoded text");
      }
    case "html_encode":
      return htmlEncode(input);
    case "html_decode":
      return htmlDecode(input);
    case "rot13":
      return rot13(input);
    case "to_upper":
      return input.toUpperCase();
    case "to_lower":
      return input.toLowerCase();
    case "sha256":
      return crypto.createHash("sha256").update(input, "utf8").digest("hex");
    case "sha1":
      return crypto.createHash("sha1").update(input, "utf8").digest("hex");
    case "md5":
      return crypto.createHash("md5").update(input, "utf8").digest("hex");
    case "parse_json":
      return parseJson(input);
    case "detect_encoding":
      return detectEncoding(input);
    default:
      throw new Error(`Operation is not allowed: ${op}`);
  }
}

export function runCyberChefRecipe(
  input: string,
  recipe: unknown,
  limits: { maxInputBytes: number; maxOutputBytes: number; maxSteps: number },
): { output: string; outputBytes: number; inputBytes: number; ops: string[] } {
  if (typeof input !== "string") throw new Error("Input must be text");
  const inputBytes = Buffer.byteLength(input, "utf8");
  if (inputBytes > limits.maxInputBytes) {
    throw new Error(`Input is too large (${inputBytes} bytes). Limit is ${limits.maxInputBytes} bytes.`);
  }
  const checked = validateCyberChefRecipe(recipe, limits.maxSteps);
  if (!checked.ok || !checked.ops) throw new Error(checked.reason || "Invalid recipe");
  let out = input;
  for (const op of checked.ops) {
    out = applyOperation(op, out);
    if (Buffer.byteLength(out, "utf8") > limits.maxOutputBytes) {
      throw new Error(`Output is larger than the limit (${limits.maxOutputBytes} bytes).`);
    }
  }
  return { output: out, outputBytes: Buffer.byteLength(out, "utf8"), inputBytes, ops: checked.ops };
}
