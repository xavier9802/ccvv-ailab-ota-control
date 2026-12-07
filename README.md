# CCVV AILAB OTA control

Public, narrowly scoped release-control implementation only. The product source and build artifacts remain in the private source repository. No application code, server config, credentials, private CI logs or test artifacts are published here.

A protected main PR authorizes one exact private build commit, workflow run/attempt, artifact SHA-256, candidate SHA-256, immutable image digests, public release notes and current signed feed SHA-256/sequence. The controller verifies the private artifact via read-only Actions access, never executes it, signs using its own protected environment and publishes verified signed metadata via a separate feed-only credential.

The controller needs actual public-repository branch protection, admin enforcement, the control-ci check, no force pushes or deletion, and exact main-only environments. Do not add untrusted write collaborators, enable pull_request_target, copy private source into this repo, or upload private data. No credentials belong in the repo. Authorization review is a developer responsibility; the single-owner model does not provide independent two-person review.

Do not create release/authorization.json until signing readiness and host trust migration have been verified. Only public release authorization and signed metadata should be visible. A fine-grained source token must be restricted to the private repository and Actions read; a different feed token to the release repository and contents/pull requests write. Renew tokens before expiration. Public Actions are subject to GitHub policies; private builds still consume the private repository plan quota.
