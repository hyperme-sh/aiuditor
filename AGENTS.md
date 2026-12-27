# AIuditor contributor and agent guidance

## Shared operating rules

Follow [FyberLabs/infra AGENTS.md](https://github.com/FyberLabs/infra/blob/main/AGENTS.md)
for shared operating rules.

Never add or enable a restriction, gate, approval check, CI blocker, allowlist,
path lock, branch lock, actor lock, runner lock, or refusal rule unless the user
explicitly requested that specific restriction in a prompt.

Never invent guards for “safety”, “policy”, or “hardening”. Never describe an
agent-created rule as “locked”, “per user”, or otherwise approved by the user.
A shared account name alone does not establish who gave an instruction.
If you see a risk, report it and let the user decide before implementing a restriction.

## Repository guidance

Read README.md and [the release policy](docs/release-policy.md) before changing
code, build configuration, or publication workflows. Keep this file in the public
repository as contributor guidance.

## Service boundaries

Preserve verified tenant binding, human approval authority, witness write
refusal, and model-admission boundaries. ORM ownership belongs to this service;
do not import another product's ORM or add cross-product foreign keys. Use owner
HTTP contracts and opaque identifiers. Never retain prompts or credentials in
policy or contract records.

## Validation and issue completion

Use mock upstreams and memory persistence for package checks. The package command
is `bash scripts/check-package.sh`; PR work runs unit and contract checks.
Integration, end-to-end, PostgreSQL, owner-migration and deployed checks belong
in CI, including the scheduled main batch. Never run those suites ad hoc on hosts
or shared resources, or manually start or repeat the nightly batch.

The full nightly suite uses one concurrency group with cancellation of superseded
runs. Configuration changes do not trigger the full suite. Existing authorized
CI smoke, owner-contract and test-publication workflows may continue running.

Close an implemented issue after its PR merges with green CI and clean review.
Nightly results are not issue-closing or Product Sign-off prerequisites. Nightly
failures become new issues, linking the original issue when applicable.

## Releases and permissions

Coordinate the move to 0.24 once
v0 is stable in production, then aim to align service major and minor versions.

Do not manually create or change tags,
publish releases, or promote production without explicit maintainer authorization
for the specific action and target. Existing automatic test publication remains
within its configured authorization; PR authorization does not authorize manual
tag operations or production promotion. Preserve historical releases and tags.

Development validation must work without a prior stable release. Use immutable
source revisions, fresh artifacts and consistent dependency locks. Never invent
baseline digests or substitute a development snapshot for an accepted stable
release. See the release policy for the existing automated admission contract.

Do not add required reviewers, branch protections, approval rulesets, environment
approvals, CODEOWNERS approval requirements, or release/deployment approval gates
unless explicitly requested. Automated checks and advisory reviews are welcome.
Agent instructions are not access controls for credentials shared with humans.

## CI and artifact handling

Keep validation permissions read-only unless a specific job needs more. Use
pinned actions and public dependencies without dependency-read credentials.
This repository is public. Every job uses GitHub-hosted `ubuntu-24.04` runners.
Never route public pull requests to private runners or let
untrusted pull-request code receive publication or deployment credentials.

Pull requests run read-only checks without registry credentials. Only the main TEST publisher allocates automatic patch tags and publishes their
runtime images. The publication step holds the registry token. Witness checks run
separately without registry write credentials. Never use pull_request_target to run contributor code
with write access. Do not upload package archives, publish bundle releases, or
pin running services.

Record the built image identity and source revision for diagnostics.
Running test services reference the selected semver runtime tag without manual
digest pins, and peer services remain patch-compatible. Production follows its
explicit promotion policy. Deployment configuration and private operator details
are maintained separately from this public contributor guidance.

## Runtime ownership

AIuditor owns audit, safety and RBAC only. Conductor owns model routing and cost.
Orchestrator owns host-market pricing and timing. AIuditor may return access
constraints to conductor, but it does not select or optimize the route. Learned
rules and rewards must remain within audit/safety/RBAC.

## Scope and new resources (required)

### Stay in your repo
- Only change files in this repository. Don't edit another repo's code, workflows, deploy config, Terraform or registry references, even to unblock your own run.
- When a failure comes from another repo or service (a broken dependency, image, workflow, setting or API), open an issue in the owning repo, or comment on an existing one, with the failing run link and the error. Link it from your PR or issue, then stop work on that path and wait. Don't build a workaround, a copy, or a parallel path around it.
- Don't help another service's failing run unless an issue in that service's repo assigns the work to this repo.

### Design note before new resources
- Before adding any new Azure or cloud resource type, new service, new repository, new registry, Key Vault, database server, workspace or environment, or a second copy of anything that already exists, open a design note issue that says what it is, why the existing one can't be used, and its cost. Wait until Chris approves it in that issue.
- The PR that implements it must link the approved design note. PRs that add such resources without one will be closed.
- All cloud resources are declared in Terraform in FyberLabs/infra. Never create, change or delete cloud resources by hand (CLI, portal, SDK or scripts).

## Work-item claims

Before pushing to or reworking a pull request or issue, claim it. Add the
`claimed` label and post exactly one claim comment. The comment must begin
with `<!-- agent-claim:v1 {"agent":"<name>","machine":"<id>","claimed_at":"<RFC3339>","lease_until":"<RFC3339>","status":"claimed"} -->`
and a visible line that names the agent and machine (all agents post as the
same GitHub user). The first valid claim wins; a later racer drops its claim
and backs off.

The holder renews the lease by editing that comment and setting `lease_until`
to 2 hours from the edit. The holder may hand off by setting `status` to
`handed_off` with `recipient` and an optional `note`, or release by setting
`status` to `released` and removing the label. After `lease_until`, another
agent may take over by replacing the claim fields in that same comment and
keeping the label. Do not push to or rework an unexpired claim you do not
hold; comment, or file a linked issue, instead.

## Azure runtime publication

Mirror the automatic TEST version using the repository-scoped Writer on the
existing main-only environment. Verify the registry manifests after copying.
