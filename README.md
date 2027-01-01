# AIuditor

Policy, approvals, connections, contracts and model-admission service.
Package `aiuditor-service` 0.1.5; factory `aiuditor_service.app.create_app`;
entry point `python -m aiuditor_service.main`. Runtime routes are described in
`edge-routes.json`; model-admission guidance is in `docs/private-model-admission.md`.

Tenant operations require bound JWT credentials; X-Tenant-ID is a cross-check.
Approval resolution, contract signing and admission verdicts require a verified
interactive human session and current auditor/admin tenant membership. Global/operator/witness roles retain
their existing write boundaries; witness hydration does not grant write authority.
ORM models are owned by `aiuditor_service.models`. Hypermesh integration uses
owner HTTP contracts and opaque IDs, not cross-product SQL/FKs.

The [workspace connector contract](docs/workspace-connections.md) defines
permission checks for Odoo and Outlook tool calls from Portal and the broker.

The [optional outbound TEST worker](docs/outbound-test.md) sends scoped approval,
enforcement and audit notices over HTTP/3 with HTTPS fallback. Internal delivery
remains independent.

## Policy class selectors

Policy `prompt_class` values are case-sensitive identifiers of 1–64 ASCII
characters: an initial letter or digit followed by letters, digits, `_`, `.`,
or `-`. Names such as `prompt_injection` and `content_filter` remain exact
class selectors. Invalid values, including blank strings and `*`, return 400
without creating a policy. Omit the field or use JSON `null` to intentionally
match every class. Supplied identifiers are neither trimmed nor truncated.

Database read failures return HTTP 503 rather than an empty snapshot or a
missing-record response. Cached tenant rows remain intact while a read is
unavailable; a successful empty query still reconciles deleted rows.

See [the accounting interface](docs/accounting-interface.md) for signed commits,
backend settlement capabilities and the neutral allocation response.

Unauthenticated `GET /live` checks the HTTP process. `GET /ready` checks the configured SQL connection within two seconds. Both return an empty response. On SIGTERM the server allows active HTTP requests up to 20 seconds to finish before lifespan cleanup.

## Runtime audit rules

The package includes a public audit-rule baseline and supports tenant-private
overlays outside the image. See [rule learning](docs/rule-learning.md) for the
reviewed prompt-log/dream feedback contract, offline reward learning, validation
and explicit private activation. Raw prompts never belong in policy records.

Set `AIUDITOR_DATABASE_POOL_MODE=transaction` for a transaction-pooled database.
Each replica can open two async request connections, four synchronous owner
connections. Each violation delivery claims its own row for 60 seconds and
releases the transaction before calling Plane. Retries use the original
violation ID for Plane's replay receipt. Only the current claim token can
acknowledge or release its attempt.
Tenant context is applied when a request first uses its SQL transaction.

## Development

Use Python 3.13 and uv 0.11.26. All pinned source dependencies are public;
package and container builds require no dependency-read credential.

    uv sync --frozen
    bash scripts/check-package.sh

Package tests run from source, a fresh installed wheel outside the checkout,
and a rebuilt source distribution. Wheel runtime bytes must match source.
Upstreams are mocked and persistence is in-memory. The shared marketplace setting
check uses installed dependencies instead of searching neighboring source trees.

The hourly [Spanopticon integration workflow](https://github.com/hyperme-sh/spanopticon/actions/workflows/spanopticon-integration.yml)
runs `integration/` against disposable PostgreSQL using the latest numeric AIuditor
release tag. Check the `aiuditor-postgres` job for the tag, source commit, suite
count and both rules-only outbox results (commit and rollback). PRs run unit and
contract checks and the scoped container startup check. Do not run or dispatch
the full suite manually.

The canonical AIuditor migration bundle ships in the runtime wheel under
`aiuditor_service/migration_bundle`; `migrations/aiuditor` retains review copies.
Its frozen owner baseline remains byte-identical. The pinned shared database
package supplies generic helpers, not this service's new migration resources. Reconcile any existing monorepo database separately;
never stamp an unknown revision to force adoption of the standalone chain.
Container, deployed RLS/witness behavior, hydration and consumer cutover remain
functional acceptance checks. The GHCR TEST image is built separately from deployment.

Set `AIUDITOR_SCHEMA_STARTUP=verify` when a separate owner migration operation
has installed the image revision or a newer AIuditor revision. This read-only
check requires all tables used by the image in the public schema and an active
configured marketplace tenant. Keep the immutable baseline unchanged and
provision only this owner's chain and configured tenant reference metadata in
its reserved namespace. User identity, organizations and authorization remain
with the User HTTP authority.

Use a separate runtime login with business-table permissions and read access to
the version table and tenant references. Verify mode refuses superuser, database,
schema and table ownership, schema creation, metadata writes (including column
grants), reachable `SET ROLE`/inherited repair authority and ADMIN membership options and executable public security
definer functions. Unknown startup modes fail closed. Existing `upgrade` mode
remains the default for owner deployments; witness startup retains
its separate read-only behavior.

The additive `aiuditor_0061_owned_outbox` revision installs this owner's
`service_outbox` and tenant delivery inventory. The installed event factory uses
the owned outbox by default; delivery uses the Events HTTP relay with AIuditor's
runtime URL and a dedicated producer token. It never opens User, Payment or the
Events archive's SQL. Failed delivery retains the same UUID and facts for retry.
The native policy canary passes the policy UUID as the factory's operation
identity. PR CI checks that input against the installed factory without a
database. Scheduled PostgreSQL CI checks rollback, duplicate publication,
conflicting facts, tenant isolation and delivery retry.
The frozen baseline is unchanged. Provisioning also needs the configured tenant
reference rows, whose write authority stays outside ordinary runtime. Verify
mode additionally refuses PostgreSQL server-file and server-program roles.

PostgreSQL qualification builds only the packaged AIuditor chain and tenant
references in fresh databases. Explicit local identity-directory conversion
cases install their own temporary test tables; canonical provisioning does not
create them or adopt the retired mixed migration registry. Lifecycle-safe identity-bridge
credential handling stays on its separately pinned revision.

Uploaded-model admissions persist the queue owner's exact tenant/admission/job/device/
artifact assignment. Sandbox reports require the dedicated `AIUDITOR_LAB_REPORT_KEY`
(minimum 32 characters, different from generic internal/model tokens), HMAC-SHA256
with purpose `aiuditor.admission-sandbox.v1\n`, and the exact signed body. A tenant,
IR/service exchange, or generic internal token grants no measurement authority.
Authentication expires after five minutes; new evidence must be measured within
24 hours and after assignment. Identical evidence retries are idempotent across
restarts; changed evidence conflicts. A passing report enters human hold and never
certifies or promotes. Old unassigned rows remain closed to reports. An auditor can retry scheduling
through `POST /admissions/{id}/quarantine` with a `source_ref`; artifact metadata
comes from the persisted admission. Plane cancels an exact matching unbound run
and creates a fresh bound assignment instead of trusting old evidence. Plane's companion implementation must be
deployed before new assignments are available. Private admissions remain separate.
One-use approvals use a tenant-scoped conditional database update. Live caller,
PostgreSQL/RLS deployment and consumer cutover acceptance remain tracked in #3/#7.


## Single-operator test-plane approval policy

The default requires administrator-verified `account_type=human`, interactive
AMR, a frontend tenant session and current tenant auditor/admin membership.
The test-plane owner may explicitly set
`AIUDITOR_TEST_ALLOW_UNCLASSIFIED_APPROVERS=true` to accept an interactive
approver whose signed session has no account classification. This is the
single-operator test-system policy, not evidence of verified human identity.
Explicit service classifications, exchange/internal/smoke credentials, missing
interactive AMR, revoked membership and witness writes remain refused. This
setting creates no tenant membership or account classification and remains
false unless explicitly configured. Remove the setting and recreate AIuditor
to restore classified-human approval requirements. Do not enable it in production.

## Release channels

Runtime images publish to GHCR only when an authorized `vX.Y.Z` git tag is pushed.
The image tag equals the git tag and matches the `pyproject.toml` version for that
revision. Merged main and pull requests build and test without registry write access.
No Actions artifacts, moving channels, `test-<sha>` tags, or package releases are
published. Production promotion requires explicit authorization for its target.
Historical releases stay intact.

## Standalone runtime image

Build the installed production dependency graph from this repository's lock:

```sh
docker build \
  --build-arg SOURCE_SHA="$(git rev-parse HEAD)" \
  --build-arg BUILT_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)" -t aiuditor:local .
```

The runtime runs as UID/GID 65532, contains installed distributions rather than
source checkouts, and receives no dependency credential. The startup command
applies the installed owner schema and marketplace tenancy provisioning before
starting the service. Supply runtime database and service configuration separately.
The build imports the application with networking disabled. PRs and merged main run
package and owner-contract checks without registry write access. Main builds check the
runtime container on Linux AMD64 and ARM64 without publishing. An authorized `vX.Y.Z`
tag publishes both checked images under
`ghcr.io/hyperme-sh/aiuditor/runtime:vX.Y.Z`.
Deployments and TEST both select the runtime by that semver image tag, without digest
pins or moving channels. Existing-database adoption still requires schema compatibility.


### Internal prompt evaluation

Customer model reviews go through [ai-service](https://github.com/hyperme-sh/docs/blob/main/design/ai-service.md)
using `aiuditor.review`. AIuditor applies policy, returns the verdict to Conductor,
and keeps review records in its own database. See [content review](docs/features/content-review.md)
for rollout modes and the rules-only fallback. Shadow reviews use
`aiuditor.internal_evaluation` and leave the customer verdict unchanged.

AIuditor's internal prompt evaluation needs service-identity inference. Plane
owns placement and Gateway mediates host access through its normal access checks.
The evaluation must stay outside renter leases, contracts and accounting. The
existing auditor-ticket compatibility path still forwards caller credentials.
The service-only Plane contract and its adoption are tracked in
[Plane #19](https://github.com/hyperme-sh/plane/issues/19) and
[AIuditor #148](https://github.com/hyperme-sh/aiuditor/issues/148).

### Owner-scoped schema startup

The managed-identity migration job requires the dedicated `aiuditor` database
and `aiuditor_migration` login. The job and the startup upgrade path use the same
AIuditor-specific transaction advisory lock within a database.

The image entrypoint runs `aiuditor_service.schema_startup` before serving
requests. It upgrades only the installed `aiuditor` chain under that
migration lock, then provisions marketplace tenancy through the tenancy owner.
On an empty public schema, `upgrade` creates the tenant reference table,
applies the packaged chain from base to head, and seeds the marketplace tenant
in the same transaction. A nonempty schema without an AIuditor version table,
or a version table without exactly one revision, stops startup. The entrypoint
leaves other owners' migration histories untouched.

Production applies migrations before shifting traffic. Keep migrations additive
while the previous image can run. Defer dropping old columns or tables for at
least one release and until no running or rollback image needs them. A failed
migration leaves traffic on the previous revision. Redeploy the previous serving
image without rerunning its migration job when the upgraded schema remains
compatible and satisfies that image's startup checks. Verify mode accepts the
image's revision or a newer AIuditor revision with the required tables. Older
images that require an exact revision still refuse a newer schema.

PostgreSQL regressions cover fresh bootstrap, repeat startup, adopted-schema
upgrades alongside foreign tables, and read-only verification after an
additive migration.

## Witness owner qualification

The container entrypoint resolves the role before touching PostgreSQL. A
database-free witness skips owner migrations. A witness with a database checks
the adopted AIuditor revision and required tables in a read-only transaction;
an owner deployment must provision or upgrade that schema first. Global and
operator deployments retain the scoped owner migration path.

The PostgreSQL integration lane includes the source #716 witness refusal and
loopback HTTP framing cases. See [the security note](docs/witness-violation-security.md)
for tested boundaries and the remaining deployed acceptance. These cases run in
`integration/`, separately from the in-memory package suite.

The source #715 PostgreSQL authority cases additionally qualify one successful
consumer among four concurrent attempts, consumed state after reconnect,
foreign-tenant invisibility under a non-superuser/non-BYPASSRLS role, refusal of
expired/denied/session/already-consumed approvals, and current auditor/admin
membership checks after role removal or user deactivation. These are owner-fixture
checks with locally signed tenant sessions; they do not qualify a live identity
provider or production policy settings.

### Package preparation

`bash scripts/check-package.sh --fixtures` runs the existing source, fresh-wheel
and rebuilt-source-archive consumers without private Git credentials. Fixtures
are built from the exact clean Git revisions already pinned by this package;
the manifest records their digests and source provenance. The verifier checks
root metadata, the complete active lock graph and transitive wheel metadata,
including the explicitly declared uv database override. This is qualification of
the effective uv graph; it does not establish portable installer resolution of
conflicting transitive database pins without that override.
Explicit private extras and unrecognized conditional pins fail closed.

The read-only pull-request workflow discards temporary package checks after
validation. It uploads no distribution files and publishes no releases.

Pull requests validate source and installed package forms using verified
public dependency-wheel fixtures. Main builds use the pinned public source
dependencies without dependency-read credentials. See the retained
[release policy](docs/release-policy.md) for compatibility, artifact provenance,
and publication authority, and [AGENTS.md](AGENTS.md) for contributor guidance.

### Replacing a class's qualification model

Catalog entries are class-scoped. The default NX suite uses
`llama-3.1-8b-q4-nx`, while AGX retains `llama-3.1-8b-q4`; their artifact pins can
match without relabeling either hardware class. Existing suites are preserved
at startup. A program operator can move an existing suite member with
`PUT /api/v1/aiuditor/suite/{member_id}` using `class_id`, `catalog_id`, `pack_id`,
`expected_catalog_id`, and `expected_pack_id`. The member ID and class remain
unchanged; stale expected configuration or another member for the target model
returns 409. The operation serializes with other program edits and bootstrap.

This changes program configuration only. Existing envelopes remain recorded under
their original model IDs; no measurements, host certification or activation are
granted. Fresh assigned native qualification must establish the new reference.

Generic `purpose=service` keys cannot add or replace reviewed suite members,
even when they carry self-requested operator scope strings. Their compatibility
seed endpoint initializes only empty default classes and preserves any existing
operator-managed workload and pack. Qualification program changes require the
existing authenticated tenant-session `operator:program` authority.

### Container distribution

Authorized `vX.Y.Z` tags publish an image index at
`ghcr.io/hyperme-sh/aiuditor/runtime:vX.Y.Z` for `linux/amd64` and `linux/arm64`.
Consumers use the same semver tag on both architectures. Each image reports its
source revision for diagnostics.
PR and main checks are read-only. All jobs use GitHub-hosted runners. Only the
semver-tag publication job can push to GHCR. It verifies the built image and tag
authority before updating the version tag.
No Actions artifacts, package bundles or test prereleases are published. Package
checks use temporary wheel/source-archive files that are removed after validation.

### Allocating an existing host connection

Catalog allocation excludes host connections whose existing lease is already
bound to a contract in AIuditor or on the plane. It selects another eligible
connection or returns 409 before creating signed authority. Existing unbound
renter leases retain their reuse path; lease validation occurs before signing.
This is a selection precondition, not a distributed allocation transaction.

### Provider destination policy

The operator must set `AIUDITOR_PROVIDER_ALLOWED_HOSTS` to comma-separated exact
ASCII hostnames, for example `api.vendor.example,inference.vendor.example`.
Unset/empty configuration permits no provider destinations. Wildcards, suffix
matching and tenant-supplied exceptions are not supported. Configure the actual
provider hostname before enabling its connection; this change alone does not
configure or qualify a live provider.

Provider endpoints require HTTPS on port 443, with no credentials, query,
fragment, escaped path/host, whitespace or backslash. Each request resolves the
approved hostname once, rejects the entire answer set if any address is not
public (including mapped/transition IPv6), and connects to one validated numeric
address. The original Host header and TLS server name are retained with normal
certificate and hostname verification. Redirects and environment proxies are
disabled; a redirect response is returned without forwarding credentials to its
target. DNS/connect failures are not retried against another destination.

This uses HTTPcore's documented [SNI hostname extension](https://www.encode.io/httpcore/extensions/#sni_hostname)
with HTTPX [environment handling disabled](https://www.python-httpx.org/environment_variables/).
Package regressions include real loopback TLS: a trusted certificate for the
original hostname succeeds through the pinned socket, and a trusted certificate
for another hostname is refused before sending HTTP headers. This is transport
qualification, not live provider acceptance or deployment.

Runtime publication checks the built image and authorized semver version tag.
Build completion does not imply deployment or production acceptance. Operator
procedures are maintained separately from this contributor documentation.

Signed class-envelope reports commit their immutable receipt, envelope and an
owner-local event obligation in one transaction. Event identity and occurrence
time come from the accepted measurement, so retries and relay failures preserve
one UUID and facts. Replaying an older receipt can recover a missing obligation;
a uniquely matching stored uncorrelated event is preserved, including one already
delivered. Ambiguous stored events refuses reconciliation. This path uses the
owned outbox even when another publisher transport is configured; the existing
owner relay handles delivery. It does not repair fixture topology or authorize
another run's measurement.

### Sustained decode references

A full-context qualification can publish signed lab-envelope protocol 2 under
the HMAC domain `aiuditor.lab-envelope.v2\n`. The report binds the existing
tenant, job, device, artifact and runtime to `measurement_protocol:
sustained-decode-v2` and the measured image digest, decode token count and
elapsed milliseconds, and context-fit token counts and elapsed milliseconds.
At least 64 decode tokens are required. The reported decode rate must match
the measured count and time, and the prompt and generated context tokens must
sum to the bound context. Replacement uses the same signed revision
precondition.

Use `GET /api/v1/aiuditor/envelopes?measurement_protocol=sustained-decode-v2`
to select the new protocol. Default reads continue to return the legacy
whole-request reference. Each protocol has its own reference row and event
version. A legacy job ID cannot establish a sustained reference.

Protocol 3 uses the separate HMAC purpose `aiuditor.lab-envelope.v3\n` and
`sustained-decode-v3`. It records a warm-up and three timed local decode
repetitions. AIuditor verifies the median and derives the max-minus-min spread
in tokens per second from the repetitions alone. Select this reference with
`measurement_protocol=sustained-decode-v3`. Existing readers retain their
protocol-specific views and revisions.

The scheduled metadata intake also requests a sustained benchmark for declared
core-suite members missing a verified sustained reference. Plane owns lab
assignment and retry deduplication. Older Plane builds and classes without a
capable lab host defer the request.

## License

AIuditor is distributed under Apache-2.0; see LICENSE and NOTICE. Dependencies
retain their own licenses. Agent guidance and release policy remain in this repo.

## Runtime ownership

AIuditor owns audit, safety and RBAC only. Conductor owns model routing and cost.
Orchestrator owns host-market pricing and timing. AIuditor may return access
constraints to conductor, but it does not select or optimize the route. Learned
rules and rewards must remain within audit/safety/RBAC.

## Atomic owner events

Event-producing API operations use the owner's SQL transaction for their business
writes and outbox inserts. Store reads, deletes, approval consumption and nested
program/contract writes join that transaction. No service path chooses a shared
log or Service Bus publisher. The existing owner migration chain already supplies
the outbox and tenant registry; no coordinated peer upgrade is required.

Event identity is derived from service, tenant, event type and canonical domain
facts, plus the persisted revision for mutable suite membership. Restoring an
earlier suite configuration emits a new transition; retrying that revision does
not. An additive owner migration initializes existing members at revision zero.
Rewriting the same fact deduplicates; a new object or changed domain fact
is a distinct event. This does not add a new HTTP request-idempotency contract.
The lab-report path retains its existing atomic writer. Violation filing commits
the violation and event before attempting external enforcement, preserving pending
work when that peer is unavailable. Admission submission and its event likewise
commit before lab dispatch, and a named verdict and its event commit before
retryable catalog promotion. Catalog allocation commits signed authority before
requesting a remote lease; the returned binding and event commit together. A failed
event write leaves the signed contract available to reconcile the issued lease.
Hypermesh retains the Ed25519-signed ticket. AIuditor keeps the metadata
needed to retry the same grant after an outbox failure. The auditor grant
response exposes the lease and device references, purpose and expiry, while
internal retry metadata stays private. Signed ticket bodies stay out of
AIuditor grant records, exports and witness snapshots.
SQL pool checkout uses a separate bounded executor so waiters cannot starve route
workers; cancellation returns the connection. Events never become authorization decisions.

Memory persistence stages operation-local changes and checks conflicting writes
before committing them; a failed operation cannot erase another request's rows.
The optional test event sink observes only committed events.

Infra's scheduled adapter registers 80 SQL cases across the 20 other producers
and one auditor ticket recovery case,
covering commit, forced rollback, failed outbox insertion and event retry. These
cases live under `nightly/`; ordinary PR checks remain unit and contract checks.

Enrolled-host tool policy and machine-signed review are documented in
[host capabilities](docs/host-capabilities.md). This is separate from model routing.

## Verify an Azure runtime release

After a successful `package.yml` run for an authorized `vX.Y.Z` tag, the
**Publish the qualified runtime version to Azure** workflow mirrors that qualified
image under the same `vX.Y.Z` in the release registry. A manual run accepts only
the version tag; it reuses the successful tag publication run for that revision.
The qualification job summary links the tag build and records its source commit,
build attempt and OCI digest. The publish job reports the two version tags it verified.

For independent verification, resolve the source commit with `gh api "repos/hyperme-sh/aiuditor/commits/$VERSION_TAG" --jq .sha`. Open the linked `package.yml` build for the tag push at that commit. Its successful `Qualified OCI sha256:…` job gives the expected image digest. Inspect both published version tags and compare each result to that digest.

```sh
docker buildx imagetools inspect "ghcr.io/hyperme-sh/aiuditor/runtime:$VERSION_TAG" --format '{{printf "%s" .Manifest.Digest}}'
az acr repository show --name "$ACR_NAME" --image "aiuditor:$VERSION_TAG" --query digest -o tsv
```

## Container image selection

Container builds and CI select images by version or channel tag. CI checks
Dockerfiles, Compose files, and workflow image declarations for digest selectors.
A resolved digest may be recorded as provenance.

### Managed PostgreSQL container operation

Set `AIUDITOR_DATABASE_AUTH=managed-identity` to use the image entrypoint for
production. Both operations resolve the marketplace tenant from the HTTPS Auth
origin in `AIUDITOR_AUTH_URL` and renew the assigned identity's PostgreSQL
credential. Supply `AZURE_CLIENT_ID`, `DATABASE_URL` and the matching libpq
host, role, port and TLS settings. Use `AIUDITOR_OPERATION=migrate` with the
migration role on port 5432 to provision the schema and runtime grants. Use
`AIUDITOR_OPERATION=serve` with the runtime role on port 6432 and
`AIUDITOR_SCHEMA_STARTUP=verify` for serving.

### Spanopticon release Compose

Set `AIUDITOR_DATABASE_AUTH=compose` to check the deployment settings before
native migrations and full API startup. Supply the isolated `aiuditor`
PostgreSQL database URL using the psycopg driver, `MARKETPLACE_TENANT_ID`,
`AIUDITOR_ROLE` (operator or global), and `AIUDITOR_INTERNAL_TOKEN` or the
control plane token registry. Startup reports invalid setting names together
without logging their values. The image manages its own public schema and
local tenant reference metadata. Machine credential state stays behind the
AIuditor API. Plane receives no AIuditor database credentials.

### Managed TEST Halo programs

The private operator with `HYPERMESH_DEPLOYMENT_TIER=test` fills empty
marketplace suites for AMD Ryzen AI Max 395 and 495. Each uses pack-v1 and
its own `native-llama-3.1-8b-q4-<class_id>` catalog. Existing operator choices
survive restarts. This creates no measurement, authorization or approval.
Plane must bind the reviewed model and submit signed qualification measurements
through the existing conditional envelope API before recertification.
