# AIuditor data plane

Plane, Portal, Conductor, Gateway and Edge use the existing HTTP resources.
The public routes under `/api/v1/aiuditor`, machine and capability endpoints,
and workspace connections keep their existing credential and response contracts.
No caller needs a database login. A move to a standalone PostgreSQL server
uses the same owner schema, migrated data and grants with a new `DATABASE_URL`
and matching connection settings on AIuditor and its relay.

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
