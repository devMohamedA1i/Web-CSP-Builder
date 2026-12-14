import { describe, expect, it } from "vitest";
import { buildCsp, generateNonce, lintCsp, withNonce } from "../src/csp";

describe("CSP builder", () => {
  it("builds directives in canonical order with nonce substitution", () => {
    const csp = buildCsp(
      { "script-src": ["'self'", "{nonce}"], "default-src": ["'self'"] },
      { nonce: "abc123" },
    );
    expect(csp).toContain("default-src 'self'");
    expect(csp).toContain("'nonce-abc123'");
  });

  it("lints conflicts", () => {
    const issues = lintCsp({ "script-src": ["'unsafe-inline'", "'unsafe-eval'", "*"] });
    expect(issues.some((i) => i.message.includes("unsafe-eval"))).toBe(true);
    expect(issues.some((i) => i.message.includes("wildcard"))).toBe(true);
    expect(issues.some((i) => i.directive === "object-src")).toBe(true);
  });

  it("adds nonces and passes a clean policy", () => {
    const policy = withNonce({ "script-src": ["'self'", "'unsafe-inline'"] }, "xyz");
    expect(policy["script-src"]).toContain("'nonce-xyz'");
    expect(policy["script-src"]).not.toContain("'unsafe-inline'");
    const clean = lintCsp({
      "default-src": ["'self'"], "object-src": ["'none'"], "base-uri": ["'self'"], "frame-ancestors": ["'none'"],
      "script-src": ["'self'", "'nonce-xyz'"],
    });
    expect(clean).toEqual([]);
    expect(generateNonce().length).toBeGreaterThanOrEqual(16);
  });
});
