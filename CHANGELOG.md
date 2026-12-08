# Changelog

## 0.4.0 (2026-12-08)


### Features

* **mcp,oauth,parity:** host OAuth 2.1 + Bearer MCP server at /mcp and enforce 100% 125-tool parity across API, OpenAPI, SDKs, local MCP, and docs (0eb4850)


### Bug Fixes

* **ci,mcp,parity:** resolve Rust 1.100 clippy, OSS denylist, 125-tool contract suite, and release-please manifest (2bfd3d7)

## 0.3.0 (2026-12-06)


### Features

* ship OpenAPI hosting, 17-tool MCP parity, idempotency keys, durable runs, ring0 run/review, and fork-review quickstart (7556622)


### Bug Fixes

* **mcp-server,cli:** depend on @ring0/sdk ^0.4.0 and bump CLI to 0.3.0 (5cbfb63)

## 0.2.0 (2026-12-05)


### Features

* **cli,api,web:** add CLI self-update, browser auth login, and default idle auto-hibernate off (7853196)
