# Release policy

AIuditor is distributed as a GHCR container under Apache-2.0. LICENSE and NOTICE
ship in the runtime image. The source package version remains declared in
`pyproject.toml`; this change does not advance it or authorize a stable release.

## Validation and TEST distribution

PR unit and contract checks and clean review determine issue completion. Full
integration remains in scheduled CI; failures become new issues rather than
holding implemented issues open. Development checks require no prior release.

PR checks are read-only and run on GitHub-hosted runners. Each main push
allocates the next patch of the major.minor in `VERSION`. The same workflow
publishes the Linux AMD64 and ARM64 runtime in GHCR and mirrors the exact
manifest into ACR. Both registries receive the immutable `vX.Y.Z` and the
`latest` pointer. Infra resolves the published TEST pointer to a semver tag
and deploys it using patch-compatible contracts.

The Git tag identifies the container release. The image reports its source
revision for diagnostics. Temporary package builds stay within CI.

## Production and authority

A successful build or TEST publication is not deployment or production acceptance.
Production promotion, stable tags/releases and package-version changes require
explicit maintainer authorization for the specific target and action. There is
no automatic stable publication workflow. Historical tags and release records
remain intact; do not overwrite them or treat a TEST image as a stable baseline.

Do not add required reviewers, branch protections, environment approvals or other
human approval prerequisites unless explicitly requested. Automated checks and
advisory reviews are welcome. Maintainer authorization to perform a publication
is distinct from adding GitHub approval settings.

Public contributor documentation describes these contracts and workflows. Private
deployment topology and business plans belong in private operator documentation.

## Public source transition

`public-source.yml` scans the committed source and a disposable single-root-commit
copy with checksum-verified gitleaks, including dependency wheel archives. The
copy is deleted after scanning; it is not uploaded or published. This preserves
AGENTS.md, this policy, license notices and technical compatibility provenance.
Changing repository visibility or replacing existing history remains a distinct
operation against an explicitly selected repository; the cleanup workflow does
neither. Private operational documentation remains in the operator repository.

The existing GHCR runtime package is public. Subsequent semver-tag publications
remain in that public package; creating a differently named package requires its
own visibility configuration. CI checks access to the published index and both
verified platform manifests using an anonymous token after each tag publication.
