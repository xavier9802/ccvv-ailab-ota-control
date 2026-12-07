# CCVV AILAB OTA control

This public repository is the isolated OTA trust, signing and publication controller. Product source and private CI artifacts remain in the private source repository.

## Autonomous routine release

1. GPT/authorized developer commits product code and the matching stable release request to private main in one reviewed change; GPT also commits a short-lived exact-commit release intent to protected control main.
2. The private OTA workflow runs locked tests, builds immutable Core/Worker images, generates SPDX SBOMs, and derives seven release gates from exact private evidence. A failed gate fails the candidate job and leaves a diagnostic artifact; it never produces a signed release.
3. This repository polls the private Actions workflow every five minutes using the existing read-only SOURCE_ACTIONS_READ_TOKEN. It accepts only a completed successful run, the exact candidate artifact digest, exact source commit, zero-waiver stable request, and seven PASS gates whose evidence hashes are rechecked.
4. The existing ota-signing Environment signs the exact candidate. The signing key is never put in source files, candidate artifacts, logs, the feed publisher job or the production host.
5. The existing release-publishing Environment publishes the signed feed using the feed-only token. Publication verifies the merged release-repository transaction and every public byte.
6. The AILAB backend detects the signed stable feed. An administrator clicks Apply once; the host agent performs backup, compatibility preflight, deployment, health checks and automatic rollback on failure.

No human per-release approval, manual artifact download, offline signature upload or manual feed PR is required. GPT creates the exact-commit intent PR as part of development; the controller checks it and automatically handles publication after the candidate passes. The one-time protected control-repository PR and existing Environment configuration remain security boundaries.

## Safety and cost

- The control repository never executes code from the private candidate. It parses an allowlisted archive and signs only verified immutable image digests.
- The source token is read-only and scoped to the private source repository. The private source branch is not assumed protected on GitHub Free. Protected control main authorizes only the exact intended source SHA, canonical request hash, expiry and preceding signed feed. An arbitrary source write cannot create a new intent. The feed token is scoped to the public release repository. The signing key is available only in the protected ota-signing Environment.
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


## Free authority release intent

The source repository stays private and may have no branch protection. The protected public controller is the authorization boundary. GPT creates a protected-control PR containing only release/intent.json (format 1, exact sourceCommit, stable version, SHA-256 of the canonical release request, expectedFeedSequence, expectedFeedSha256, issuedAt and expiresAt, at most seven days). Control CI validates the intent. On merge the controller discovers only that commit and a successful exact run, rechecks the complete candidate and evidence, signs and publishes. Source main must still match the intended commit. A consumed version is not issued twice. Absent, expired, changed or stale intent cannot authorize signing. No intent is created by the engine installation itself. This is single-owner protected-control authorization, not independent two-person review or equivalent private branch protection. Candidate approval still requires substantive release evidence; an intent alone is not a waiver. No signing key is supplied to candidate discovery.
