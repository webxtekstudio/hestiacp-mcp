# Contributing to HestiaCP MCP

Thank you for contributing to `@webxtekstudio/hestiacp-mcp`. Please follow these guidelines so every change remains fail-closed, well-tested, and consistent with the project documentation and security posture.

## Development Setup

Requirements:

- Node.js `>=22.0.0`
- npm (matching `package-lock.json`)
- Git

Clone and install dependencies:

```bash
git clone https://github.com/webxtekstudio/hestiacp-mcp.git
cd hestiacp-mcp
npm ci
```

## Verification Commands

Run these checks before opening a pull request:

```bash
npm run typecheck
npm run lint
npm test
npm run build
npm run check:catalog
npm run check:knowledge
npm audit --omit=dev --audit-level=high
npm pack --dry-run
```

Optional test coverage (uses `v8` provider with `text` and `lcov` reporters configured in `vitest.config.ts` when `@vitest/coverage-v8` is installed):

```bash
npx vitest run --coverage
```

## Project Rules and Invariants

1. **English and Punctuation Hygiene:**
   - Write all documentation, code comments, tests, and PR descriptions in English.
   - Never use em-dashes (`\u2014`) in code, comments, SVG assets, or documentation. Use commas, colons, parentheses, or periods instead.
2. **Evergreen Diagrams and Version Parity (`tests/docs-version-parity.test.ts`):**
   - Architecture diagrams (`docs/assets/architecture-flow.svg`, `docs/assets/modes-flow.svg`, and `docs/assets/security-flow.svg`) must stay **versionless** regarding the MCP server package version. Do not add hardcoded `V<x.y.z>` package release labels to SVGs; only the verified HestiaCP target version (`1.10.10`) is permitted where relevant.
   - When adding or removing tools, access-mode counts, or `LONG_RUNNING_TASK_TOOLS`, keep `README.md`, `SECURITY.md`, `docs/tools-reference.md`, and the SVG count labels synchronized so `tests/docs-version-parity.test.ts` passes.
   - Keep `package.json`, `server.json`, and `SECURITY.md` on the exact same release version when bumping releases.
3. **Catalog and Knowledge Drift Checks:**
   - Do not hand-edit `src/catalog/generated-catalog.ts` or `knowledge/manifest.json` without running `npm run check:catalog` and `npm run check:knowledge`.
   - Never add blocked internal HestiaCP commands (`BLOCKED_COMMANDS` in `src/catalog/overrides.ts`) to curated tools or bypass `evaluatePolicy()`.
4. **Least-Privilege Security and Redaction:**
   - Never use `shell: true` or interpolate user arguments into shell commands.
   - Keep `HESTIACP_MODE=basic` (read-only) fail-closed by default, and preserve literal-only `sudoers` generation (`src/cli/sudoers.ts`) without PCRE regexes or mid-argument wildcards so Debian 12/13 and Ubuntu 22.04/24.04/26.04 (`sudo-rs`) stay compatible.
   - Never include real server hostnames, production IPs, keys, or tokens in tests, docs, or examples. Use RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) and placeholder domains (`example.com`).

## Pull Request Checklist

- [ ] `npm run typecheck`, `npm run lint`, `npm test`, and `npm run build` pass cleanly
- [ ] `npm run check:catalog` and `npm run check:knowledge` pass cleanly
- [ ] `tests/docs-version-parity.test.ts` passes (SVGs remain versionless, tool counts match, zero em-dashes, zero private identifiers)
- [ ] New tools/flags update `docs/tools-reference.md`, `docs/multi-server-and-overlays.md`, `docs/security-and-sudoers.md`, and `src/cli/sudoers.ts` where applicable
- [ ] Security-sensitive changes include unit tests covering invalid inputs, fail-closed denials, and redaction
