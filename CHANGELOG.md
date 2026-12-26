# Changelog

Changes to the Rust crates (`access-gate-gateway-core`, `access-gate-gateway`), the Rust Worker, the image and the workflows. The one version covers
every artifact (D16), so a release is a release of all of them. The history of the npm package up to 0.0.33, which also records every earlier
release of the whole repository, is in [gateway-workers/CHANGELOG.md](gateway-workers/CHANGELOG.md).

## Unreleased

- CI: the daily origin-lock check compares the Worker's origin with the probed one in a job of the `production` environment, because the secret it reads (`UPSTREAM_URL`) moved there on 2026-12-25; the job makes no deployment record and does not run on pull requests.
- The image's HTTP client names its TLS crypto provider (aws-lc-rs, the one hyper-rustls already used implicitly) through `with_provider_and_webpki_roots`, because hyper-rustls 0.27.11 deprecates `with_webpki_roots` and the crate denies warnings; `Cargo.lock` moves to hyper-rustls 0.27.11. TLS behaviour is unchanged (workspace FU-0318).
- CI: crates-publish.yml reads the green Rust CI result too and checks the tag against the versions itself; the green-CI read is pinned to the web-foundation commit that refuses a tag on a commit that is not on main (workspace FU-0361).
- CI: the image and npm releases read the green CI result instead of running CI again (the npm release's own `verify` steps are replaced by a read of `node-ci.yml`, which it calls only when there is no green run); each checks npm == crate == tag itself, because a run on main has no tag. The private-registry mirror job is removed (the private registry is filled on the node).

## 0.0.42 - 2026-12-17

- The denial log can tell one wallet's repeated refusals from many wallets' (FU-0258, D166). The core hands the address a refused proof **claimed** up with the denial (`verify_access_request_claimed`, `JsonReply::claimed`; the old `verify_access_request` is unchanged, the claim is never in a body, so the two gateways' answers and the differential run are unchanged), and `logtag::claim_tag` turns it into eight hex characters: `HMAC-SHA-256(key, "access-gate-denial-v1" 0x00 address)`, first four bytes, with HMAC written out over `sha2` and checked against RFC 4231. The Worker appends ` claim=<tag>` to its `denied status=… reason=…` line only when the new secret `LOG_HMAC_KEY` (at least 16 characters, else the Worker refuses to start) is set; without it the line is as before. The address and the key are never logged (a workerd test reads the log and checks both, and recomputes the tag with Node's HMAC). `deploy-worker-rust.yml` checks the key's length and applies the secret with the code in one version (`secret bulk`), leaving the other secrets as the live version has them.

## 0.0.41 - 2026-12-12

- The gateway's own errors answer as RFC 9457 problem documents when the client sends `Accept: application/problem+json` (FU-0278, D178): `type` `about:blank`, `title` (the status phrase), `status`, `detail` (the `error` sentence), with `error`, `code`, `nonce` and `expiresAt` kept as extension members, content type `application/problem+json` and `Vary: Accept`. A request without that Accept (including `*/*`, `application/json` and `q=0`) gets the legacy body byte for byte, with no extra header, so the differential run against the TypeScript Worker is unchanged (13 scenarios green). The rules are one module in the shared core (`problem`), applied by the Worker (`Out::negotiate_problem`, after the route) and by the native gateway (`negotiate`, in the outermost layer; an upstream's own answer is never converted). The legacy body is retired with the next protocol version.

- The shared core denies `clippy::indexing_slicing` and `clippy::unwrap_used` (with `string_slice`) for non-test code (audit F61, FU-0263): the 29 flagged sites use `get`, `split_at_checked`, `first_chunk`, slice patterns and poison-tolerant locks, with the same behaviour (a length the buffer cannot hold reads as the end, not a panic). The one test helper that asserts and indexes, `unframe_request_for_test`, is built only with the new `test-support` feature, which the gateway's own tests turn on. Core tests pass natively and as wasm32-wasip1; ships with the next Worker deploy.

## 0.0.40 - 2026-12-10

- `Cargo.lock` (and `core/fuzz`): `serde_json` 1.0.157 (RUSTSEC-2026-0649, 0650 and 0659: untrusted JSON could overflow the stack), `serde` 1.0.230 (1.0.229 was yanked) and `ecdsa` 0.17.1 (0.17.0 was yanked).
- The runtime base is the distroless `cc-debian13:nonroot` rebuild `sha256:14722696…` (glibc 2.41-12+deb13u6): it fixes CVE-2026-136270 in `libc6`.
- The test fullnode stub (`worker/tests/lib/stubs.mjs`) now sends the transaction's `sender` in `GetTransaction`: `@mysten/sui` 3 refuses a transaction without one (a real node always sends it), which made the TypeScript Worker answer 502 in the differential run.
- The Worker's test harness and the npm Workers package move to `@mysten/sui` 3.1.1 (the harness signs the golden proofs; nothing shipped contains it) and to `@meddleware/access-gate-client` 0.0.16 and `access-gate-gateway-client` 0.0.24.

- The Worker logs one line per refused request (status and reason code only: never an address, proof, token, IP or path) and enables Workers Logs with invocation logs off (`[observability]` in `worker/wrangler.toml`; about 7 days on the Free plan). It takes effect at the next deploy (FU-0034, D166).
- CI: the core's tests also run for `i686-unknown-linux-gnu`, which has the 32-bit `usize` of the Worker's wasm32 target (F60, FU-0037).
- The Worker test harness moves from `@mysten/sui` 2.38.0 to 2.39.1 (it signs the golden proofs; nothing shipped contains it). All 192 suites pass on Node 26 locally; the failure that held the pin back (FU-0232) did not reproduce. Dependabot may propose minors for `worker/` again.

## 0.0.39 - 2026-12-06

- The runtime base is the distroless `cc-debian13:nonroot` rebuild `sha256:46bae195…` (Debian 13.8, OpenSSL 3.5.10): it fixes CVE-2026-107494 and CVE-2026-124709 in `libssl3t64`, which the image scan refused in the old base (workspace FU-0227).
- Dependency updates (Rust crates, the Rust toolchain image, the Workers' npm packages); the Worker harness stays on `@mysten/sui` 2.38.0 (2.39 fails the golden tests on Node 26, FU-0232). No behaviour change.

## 0.0.38 - 2026-12-04

- The deploy's origin check (`report-origin-check`) accepts the origin verifier's `401` with a `WWW-Authenticate: DPoP` challenge (and no `cf-access-domain`) as a pass: only a request that Access let through can get that answer, so the service token is accepted. Without this the Worker could not be deployed once the relay origin sat behind the verifier (ADR-0016 stage 7). The same status from Access, or with any other challenge, still fails the deploy.
- **Fail closed:** `UPSTREAM_OIDC_OPTIONAL` is no longer set in `wrangler.toml`. The relay origin is behind the origin verifier (ADR-0016 stage 7), which refuses a request without a valid token, so a Worker that cannot get a token now answers 502 instead of sending an upload that is refused. The flag stays in the code for a future rollout.

## 0.0.37 - 2026-12-04

- The token request to the identity provider now carries `User-Agent: access-gate-gateway/<version>`. A Worker's `fetch` sends no `User-Agent` of its own, and the platform's edge rule that refuses a request without one (every browser sends one) blocked all token requests, so the machine credential of 0.0.36 was never presented (an upload still passed through the Access headers while `UPSTREAM_OIDC_OPTIONAL` was on). The black-box suite's identity-provider stand-in now requires it.

## 0.0.36 - 2026-12-03

- The Rust Worker can present a **machine credential** to its upstream (ADR-0016 stage 7): with the secret `UPSTREAM_OIDC_KEY` (the private ES256 JWK of the client `relay-worker`) set, every upstream request also carries `Authorization: DPoP <token>` and a DPoP proof made for exactly that request (RFC 9449), next to `UPSTREAM_AUTH_HEADERS`. The token comes from the platform's identity provider with a signed client assertion (`private_key_jwt`, RFC 7523) and is kept for its five-minute life; the DPoP key is made per isolate and never stored. The new core module `machine` builds the documents (pure, deterministic, 10 tests); the Worker adds the token request and the cache. Without the key nothing changes; a key without its companion variables, or a malformed one, is refused at start-up. `UPSTREAM_OIDC_OPTIONAL=true` (the `wrangler.toml` default during the rollout) lets an upload go on with the Access headers alone when no token can be had.
- A client's own `DPoP` request header is now dropped before forwarding, like `Authorization` (both Workers).
- `access-gate-gateway-ci check-upstream-oidc` validates the key with the Worker's own parser before a deploy; the Deploy Worker (Rust) workflow runs it and applies `UPSTREAM_OIDC_KEY` together with `UPSTREAM_AUTH_HEADERS` in one version (`versions secret bulk`).
- Tests: 10 for the core module, one for the settings, one for the CI check, and a black-box suite (`worker/tests/machine.test.mjs`) in which stand-ins for the identity provider and the origin verify the assertion, the proofs, the `ath`, the address and the replacement of a client-supplied `DPoP` for real.

## 0.0.35 - 2026-11-27

- The distroless base image of the gateway image is updated to the digest that fixes the libzstd advisory (0.0.34's image failed its scan and was not signed; the 0.0.34 crates and npm package are unchanged by this).

## 0.0.34 - 2026-11-27

- The configuration errors for `ALLOWED_ORIGINS` and `PUBLIC_PATHS` name the entry by its position and no longer repeat it (the Rust core and the
  TypeScript Worker alike), so a list that was pasted with something sensitive in it is never echoed.
- `access-gate-gateway-core` no longer exports `chain::_unused_now_ms`, a function that returned zero and had no caller.
- `missing_docs` and `clippy::missing_docs_in_private_items` are denied in the workspace lints (and the Worker's own), and every item, field and variant has a
  doc comment. The sources, scripts, manifests and workflows carry line-level comments, and `CONTRIBUTING.md` is added.
- The chain client's tests moved from `gateway-rust/src/sui_rpc.rs` to `gateway-rust/src/sui_rpc_tests.rs`, next to `router_tests.rs`; no test changed.
- Dependabot no longer carries an ignore rule for the `golang` image, which the Dockerfile does not use.
- No other behaviour change.

## [0.0.44] - 2026-12-19

### Changed

- Published from the GitHub organisation `meddleware-hq`: the repository moved, so the release signature, provenance and registry namespace follow. No code change.

## [0.0.43] - 2026-12-19

### Changed

- Published from the GitHub organisation `meddleware-hq`: the repository moved, so the release signature, provenance and registry namespace follow. No code change.

