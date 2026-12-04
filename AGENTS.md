# AGENTS.md

Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 stdio server (`@ring0/mcp-server`) exposing `ring0.run` Linux microVM tools to AI coding agents.

## Canonical Reference
- Concise index: https://ring0.run/llms.txt
- Full platform reference: https://ring0.run/llms-full.txt
- Human and interactive docs: https://ring0.run/docs

## Environment
- Required: `RING0_API_KEY`
- Optional overrides: `RING0_API_URL` (defaults to `https://api.ring0.run`) and `RING0_EDGE_URL` (defaults to `https://on.ring0.run`)

## Local Verification
```bash
npm run typecheck && npm run build && npm test
```

## Conventions
- `ring0.run` is a US bare-metal platform with automatic server-side placement; do not expose or fabricate multi-region selectors in MCP tool schemas.
- Keep source and tests in strict TypeScript with zero runtime dependencies.
- Never use em dashes in copy, comments, docs, or tests.
