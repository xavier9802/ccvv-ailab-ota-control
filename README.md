# CCVV AILAB OTA control

This public repository is the isolated OTA trust, signing and publication controller. Product source and private CI artifacts remain in the private source repository.

## Autonomous routine release

1. GPT/authorized developer commits product code and the matching stable release request to protected private main in one reviewed change.
2. The private OTA workflow runs locked tests, builds immutable Core/Worker images, generates SPDX SBOMs, and derives seven release gates from exact private evidence. A failed gate fails the candidate job and leaves a diagnostic artifact; it never produces a signed release.
3. This repository polls the private Actions workflow every five minutes using the existing read-only SOURCE_ACTIONS_READ_TOKEN. It accepts only a completed successful run, the exact candidate artifact digest, exact source commit, zero-waiver stable request, and seven PASS gates whose evidence hashes are rechecked.
4. The existing ota-signing Environment signs the exact candidate. The signing key is never put in source files, candidate artifacts, logs, the feed publisher job or the production host.
5. The existing release-publishing Environment publishes the signed feed using the feed-only token. Publication verifies the merged release-repository transaction and every public byte.
6. The AILAB backend detects the signed stable feed. An administrator clicks Apply once; the host agent performs backup, compatibility preflight, deployment, health checks and automatic rollback on failure.

No per-release authorization PR, manual artifact download, offline signature upload or manual feed PR is required. The one-time protected control-repository PR and existing Environment configuration remain security boundaries.

## Safety and cost

- The control repository never executes code from the private candidate. It parses an allowlisted archive and signs only verified immutable image digests.
- The source token is read-only and scoped to the private source repository. Before signing, the controller also verifies that the private source `main` branch is protected; an unprotected source branch is a hard block. The feed token is scoped to the public release repository. The signing key is available only in the protected ota-signing Environment.
- Feed sequence, signed history digest, candidate artifact digest, source commit and workflow attempt are pinned to prevent replay, substitution or duplicate publication.
- A failed test, missing SBOM/license evidence, unknown image license, untrusted key or stale feed blocks publication. No gate is converted into a waiver.
- Reuses existing repositories, Actions, GHCR, GitHub Pages, GitHub App and Environment secrets. No new paid GitHub service or runner is configured. Private build jobs continue to consume the existing private-repository Actions quota.
- The five-minute schedule uses the public control repository's existing hosted Actions workflow; no production server polling process is introduced.

## GPT repair boundary

The pipeline emits private machine-readable diagnostics and evidence when a gate fails. In an active ChatGPT development session, GPT can inspect the exact failed run, repair source and push a new reviewed change. ChatGPT is not a resident background process inside GitHub Actions. Unattended autonomous source modification would require a separately configured model runtime/API credential and sandbox; it is not enabled by this change. Retries never bypass the failing gate.

## One-time configuration

The existing main-only protected environments must remain:
- ota-signing: OTA_ED25519_PRIVATE_KEY (sign step only), SOURCE_ACTIONS_READ_TOKEN, RELEASE_KEY_ID, RELEASE_PUBLIC_KEY_SHA256, OTA_TRUST_REGISTRY
- release-publishing: OTA_FEED_TOKEN

No secret is copied into this repository. Keep main protection, required control-ci, admin enforcement, no force-push and no deletion.

## Free-plan release safety status
The source branch protection check is a temporary fail-closed guard, not a claim that private-main protection is available on GitHub Free. Do not purchase an upgrade or disable the guard. The eventual Free authority policy must preserve protected-control authorization without relying on a paid source branch rule. Discovery uses only the exported, fingerprint-pinned public key; it never receives the private signing key. Public key export and signing are separate steps in the protected environment.
