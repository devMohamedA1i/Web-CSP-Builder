# web-csp-builder

Type-safe Content-Security-Policy generator with nonce helpers and directive conflict linting.
Written in TypeScript for browser-first web applications and edge runtimes, it runs locally and its test suite is fully testable offline.

## Problem

Hand-written CSP headers drift into unsafe-inline/eval combinations. This builder emits canonical policies and lints the dangerous combinations.

## Quickstart

1. Install:

```bash
npm install
```

2. Build a policy:

```ts
import { buildCsp, generateNonce } from 'web-csp-builder';

const nonce = generateNonce();
const header = buildCsp({ 'default-src': ["'self'"], 'script-src': ["'self'", '{nonce}'] }, { nonce });
```

3. Run checks:

```bash
npm run lint && npm test && npm run build
```

## Architecture

Policies are typed per directive and rendered in canonical order with `{nonce}` substitution. The linter flags missing fallbacks, permissive object-src, unsafe-inline without nonce, unsafe-eval, wildcards, and missing base/frame protections.

## Usage

```ts
const policy = withNonce(basePolicy, nonce);
const issues = lintCsp(policy);
```

Exports are `buildCsp`, `lintCsp`, `withNonce`, and `generateNonce`.

## License

Apache-2.0. See [LICENSE](LICENSE).
