export type DirectiveName =
  | "default-src" | "script-src" | "style-src" | "img-src" | "font-src"
  | "connect-src" | "frame-src" | "child-src" | "object-src" | "base-uri"
  | "form-action" | "frame-ancestors" | "manifest-src" | "media-src" | "worker-src";

export type CspPolicy = Partial<Record<DirectiveName, string[]>>;

export function generateNonce(bytes = 16): string {
  const arr = new Uint8Array(bytes);
  const cryptoObj = globalThis.crypto;
  if (cryptoObj?.getRandomValues) cryptoObj.getRandomValues(arr);
  else for (let i = 0; i < arr.length; i += 1) arr[i] = Math.floor(Math.random() * 256);
  let binary = "";
  for (const b of arr) binary += String.fromCharCode(b);
  const b64 = typeof btoa === "function" ? btoa(binary) : Buffer.from(arr).toString("base64");
  return b64.replace(/[^A-Za-z0-9+/]/g, "").slice(0, 22);
}

export function buildCsp(policy: CspPolicy, opts: { nonce?: string; reportUri?: string; reportTo?: string } = {}): string {
  const parts: string[] = [];
  const order: DirectiveName[] = ["default-src", "script-src", "style-src", "img-src", "font-src", "connect-src", "frame-src", "child-src", "object-src", "base-uri", "form-action", "frame-ancestors", "manifest-src", "media-src", "worker-src"];
  for (const name of order) {
    const values = policy[name];
    if (!values?.length) continue;
    const rendered = values.map((v) => {
      if (v === "{nonce}" && opts.nonce) return `'nonce-${opts.nonce}'`;
      return v;
    });
    parts.push(`${name} ${rendered.join(" ")}`);
  }
  if (opts.reportUri) parts.push(`report-uri ${opts.reportUri}`);
  if (opts.reportTo) parts.push(`report-to ${opts.reportTo}`);
  return parts.join("; ");
}

export interface CspIssue { directive: string; message: string; severity: "error" | "warning" }

export function lintCsp(policy: CspPolicy): CspIssue[] {
  const issues: CspIssue[] = [];
  const has = (name: DirectiveName) => (policy[name] ?? []).length > 0;
  const values = (name: DirectiveName) => policy[name] ?? [];
  if (!has("default-src")) issues.push({ directive: "default-src", message: "missing default-src fallback", severity: "warning" });
  if (!has("object-src")) issues.push({ directive: "object-src", message: "set object-src 'none' to block plugins", severity: "warning" });
  if (values("object-src").some((v) => v !== "'none'")) issues.push({ directive: "object-src", message: "object-src should be 'none'", severity: "error" });
  for (const directive of ["script-src", "default-src"] as DirectiveName[]) {
    const vals = values(directive);
    const hasNonce = vals.some((v) => v.startsWith("'nonce-") || v === "{nonce}");
    if (vals.includes("'unsafe-inline'") && !hasNonce) {
      issues.push({ directive, message: "'unsafe-inline' without a nonce defeats CSP for inline scripts/styles", severity: "warning" });
    }
    if (vals.includes("'unsafe-eval'")) issues.push({ directive, message: "'unsafe-eval' allows arbitrary code execution", severity: "error" });
    if (vals.includes("*")) issues.push({ directive, message: "wildcard source is too permissive", severity: "error" });
  }
  if (!has("base-uri")) issues.push({ directive: "base-uri", message: "set base-uri 'self' to prevent base injection", severity: "warning" });
  if (!has("frame-ancestors")) issues.push({ directive: "frame-ancestors", message: "set frame-ancestors 'none' or 'self'", severity: "warning" });
  return issues;
}

export function withNonce(policy: CspPolicy, nonce: string): CspPolicy {
  const out: CspPolicy = { ...policy };
  for (const name of ["script-src", "style-src"] as DirectiveName[]) {
    const vals = [...(out[name] ?? [])].filter((v) => v !== "'unsafe-inline'");
    vals.push(`'nonce-${nonce}'`);
    out[name] = vals;
  }
  return out;
}
