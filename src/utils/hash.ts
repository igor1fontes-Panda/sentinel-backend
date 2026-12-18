import crypto from "node:crypto";

export function sha256(input: string | Buffer): string {
  return crypto.createHash("sha256").update(input).digest("hex");
}

export function dedupHash(parts: (string | number | null | undefined)[]): string {
  return sha256(parts.map((p) => (p == null ? "" : String(p))).join("|"));
}
