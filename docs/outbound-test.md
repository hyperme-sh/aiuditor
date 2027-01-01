# Outbound TEST prototype

The existing service and internal relay start as before. The optional TEST
worker opens no listener. It sends one bounded batch per invocation of
`python -m aiuditor_service.outbound` and exits. No enrollment file setting
means no work. No deployment or enrollment is enabled by this change.

Use an isolated TEST database with the owner schema and the disposable
`QUEUE` table defined in `aiuditor_service.outbound`. The scheduled fixture
creates and drops that database. This table is separate from production
migrations. The worker reads the owner's committed events, including prior
events still present in that fixture, without modifying delivery status.

The trusted TEST enrollment file named by `AIUDITOR_TEST_OUTBOUND_ENROLLMENT`
contains the approved DNS host or IPv4 address (`host`), `tenant` and
`instance` UUIDs, permitted `purposes` and a random, dedicated `token`.
Provision a distinct bearer credential per enrollment at the peer and keep
the file private. The database connection uses the owner's `DATABASE_URL`.
The fixture provisions both sides in memory. There is no discovery, automatic
enrollment, production credential issuance or new human decision authority.

## Protocol

Each POST to `/test/aiuditor/v1/events` uses HTTP/3 over UDP 443. A timeout or
connection failure retries the same request using HTTPS on TCP 443. Both
verify the configured origin with TLS. Neither follows redirects. An HTTP
refusal or invalid receipt leaves the operation pending for the next run.
A logical session is the enrollment and can span independent connections.

The peer checks the bearer token against live enrollment on **every** message,
including duplicates. It checks tenant, instance, purpose and the event-specific
outcome. Each notice carries those identifiers, the original event UUID as
`operation`, the source record UUID as `subject`, and the event type as `kind`.

| Purpose | Source event | Outcome |
| --- | --- | --- |
| approval | approval resolved | allow once, allow session or deny |
| enforcement | contract violated | stop, suspend or refund |
| audit | policy created | allow, hold or deny |

Only these metadata projections leave the worker. They report existing facts
and cannot resolve approvals or command the local service. The peer commits
its effect and receipt together under (tenant, instance, operation). Reusing
that identity with different facts is a conflict. A matching retry returns
the original receipt without repeating the effect. The response is 204 with
`X-Receipt` equal to the lowercase SHA-256 digest of the exact compact JSON
bytes sent by the worker. The sender marks only that queue row delivered.
Keep the TEST queue and peer receipts through retries and credential rotation.

PR CI covers authorization, projections, transport selection and receipt
checks. Scheduled PostgreSQL CI runs `integration/test_outbound_postgres.py`
against a loopback peer on a shared ephemeral UDP/TCP port with a disposable
CA. It exercises the internal relay, QUIC, loss of UDP, a lost reply after
commit, reconnect and revoked enrollment. The test peer is the only listener.
This verifies a prototype in isolation and does not establish live reachability.
