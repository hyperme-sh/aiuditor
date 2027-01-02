# AIuditor data plane

Plane, Portal, Conductor, Gateway and Edge use the existing HTTP resources.
The public routes under `/api/v1/aiuditor`, machine and capability endpoints,
and workspace connections keep their existing credential and response contracts.
No caller needs a database login. A move to a standalone PostgreSQL server
uses the same owner schema, migrated data and grants with a new `DATABASE_URL`
and matching connection settings on AIuditor and its relay.

## Live tenant status

Deploy [Plane tenant status](https://github.com/hyperme-sh/plane/pull/318)
before this consumer. Set `AIUDITOR_TENANCY_PLANE_URL` to its HTTPS origin
and supply `AIUDITOR_TENANCY_PLANE_CA_FILE` for a private CA. The SQL
middleware sends the verified tenant-session or exchange bearer and matching
tenant ID to `GET /api/v1/hypermesh/aiuditor/tenant-status` with a fresh
`request_id`. It checks the echoed request ID, version, tenant and active
status before opening the request session. An inactive tenant receives 403.
An unavailable or mismatched reply prevents access with 503. Status is checked
on every request even if the original JWT remains valid after tenant deletion.
For signed broker calls, AIuditor authenticates the body before asking Plane
about the signed tenant. This check runs before opening the workspace
transaction, including for unexpired grants. Internal calls use the existing
HTTPS `HYPERMESH_SERVICE_URL` and `HYPERMESH_INTERNAL_TOKEN` with
`/api/v1/hypermesh/aiuditor/internal/tenant-status`. The request carries no
broker signature or user token. Machine issuance and introspection, phone
mesh, private admissions and capability decisions also check activity.
Revocation itself remains available to retire stale machine credentials.

## Ownership and transactions

[AIuditor's store interface](../src/aiuditor_service/data_plane.py) supplies
tenant-scoped aggregate reads and writes, conditional approval consumption,
lab reports, parent snapshots, review caching and refusal replay. The SQL
adapter configures the owner request sessions used for machine identities,
private model admissions, access policies and workspace operations. Each
transaction binds the verified tenant for row-level security. The in-memory
adapter supports package contracts and the memory witness.

Revision 0073 removes directory foreign keys from owner tables. It backfills
`service_tenants` from existing local partitions and registers new partitions
in the same transaction as the owner write. Startup can hydrate existing data
with no Plane database access. Historical upgrades leave any pre-existing
directory table untouched. Fresh installations retain no directory table.
An older runtime that requires a directory needs its original compatible
database for rollback. Tenant deletion no longer cascades from a directory.

[Plane tenant authority](current-approval-authority.md) binds the interactive
session to the current tenant and member. A configured marketplace identifier
comes from the enrollment owner or deployment configuration. Partition IDs
are opaque and grant no access.

## Event delivery

Business changes and `service_outbox` records commit together. The existing
Events HTTP relay reads the owner database with the AIuditor producer
credential configured separately for delivery to Data Plane 2 at `POST /events`.
A failed delivery keeps the original event ID for retry. The receiver does
not read the AIuditor database. No database creation sidecar is needed.

Dedicated AI-service and Conductor reads, program readers, signed accounting
commits and lab reports validate their own credentials and tenant binding
before checking current status. A valid service credential alone cannot load
an inactive tenant's policy or preserve access to its grants.
