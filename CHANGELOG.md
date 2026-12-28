# Changelog

## 0.11.0 (2026-12-27)


### Features

* **approvals:** add WebAuthn passkey step-up and bounded temporary approval leases (#186) (addaa85)
* **edge,egress,api,cli,web,sdk:** Wave 5.2 zero-CLI native SSH gateway and Wake-on-TCP VLAN service grants (#184) (e907bcc)
* **egress,api,cli,sdks,web:** add Wave 5.1 host-side typed credential engines (SigV4, OAuth2, OCI, mTLS) (#182) (cbff99e)
* **wave4:** zero-auth docs MCP, opt-in sleep_ttl_secs, API key rotation/disable/usage, RL cookbooks, and Product Radar history (#126) (4cb416b)
* **wave5:** one-flag managed credential packs and GHA actor/org runner-group guardrails (#183) (4a46890)

## 0.10.0 (2026-12-25)


### Features

* **release:** Product Radar Waves 1-3 + Vercel DeepSec Opus 5.6 remediation (#117) (98d4de7)

## 0.9.1 (2026-12-23)


### Bug Fixes

* **gha:** allow same-repo private pull_request_target, fence displaced runner exec, and persist blocked status (#81) (482163b)
* **ssh,api,edge,cli:** inject & propagate org SSH keys and add CLI SSH preflight/diagnostics (#83) (04da611)

## 0.9.0 (2026-12-22)


### Features

* launch hardening wave (live fork TLS, GHA guardrails, CLI --secret, SDK retries, Eve/MCP/.md mirrors) + 32 Opus 5.6 DeepSec fixes (#79) (67bb289)
* **platform,web,docs:** ship Dec 14-20 platform releases, 12-provider audit, /status, /changelog, and autonomous ops walkthrough (532b8ce)

## 0.8.0 (2026-12-13)


### Features

* Updated egress controls for SSH, HTTP/2 and gRPC. (5b9bc2f)
* Updated egress controls for Redis and MySQL. (5d0d6e5)
* Updated egress controls for MongoDB and Kafka. (26d58a6)
* Regular compute requires a subscription. Verified personal accounts can try a temporary demo in the Console. (204e7cf)

## 0.7.0 (2026-12-10)


### Features

* live microVM resize, fleet observability APM, ring0.md, Orgo compare, outbound-only tier egress caps, list filters, and 69 DeepSec Fable 5.2 fixes (3a25c12)

## 0.6.0 (2026-12-09)


### Features

* ship Wave 3 platform depth, isolated E2E suite, and DeepSec Fable 5.2 hardening (98c1c36)

## 0.5.0 (2026-12-08)


### Features

* **api,contracts:** implement Wave 1+2 endpoints, Postgres persistence, watchdogs, OpenAPI, and 139 MCP tools (a93fe35)
* **cli,sdks,web,docs:** complete Wave 1+2 client parity across CLI, SDKs, 139-tool MCP, Console, docs, and skills (a72d42f)
* **overflow,blog,security:** add overflow cost guardrails, plan-aware auto-hibernate, blog, and DeepSec 28-finding hardening (6cc82d1)


### Bug Fixes

* **security:** patch DeepSec Fable 5.2 findings across egress, node, api, cli, mcp-server, and console (cd34e80)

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
