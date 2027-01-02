# Outbound TEST prototype

The existing service and internal relay start as before. The optional TEST
worker opens no listener. It sends one bounded batch per invocation of
`python -m aiuditor_service.outbound` and exits. An unset outbound host
means no work. No deployment or enrollment is enabled by this change.

Use an isolated TEST database with the owner schema and the disposable
`QUEUE` table defined in `aiuditor_service.outbound`. The scheduled fixture
creates and drops that database. This table is separate from production
migrations. The worker reads the owner's committed events, including prior
events still present in that fixture, without modifying delivery status.

## TEST settings

The worker consumes ordinary environment settings managed through Infra
`config/` and its environment sync. No enrollment file is read.

| Setting | Meaning |
| --- | --- |
| `AIUDITOR_TEST_OUTBOUND_HOST` | Approved DNS name or IPv4 address. Omit to disable the worker. |
| `AIUDITOR_TEST_OUTBOUND_TENANT` | Enrolled tenant UUID |
| `AIUDITOR_TEST_OUTBOUND_INSTANCE` | Enrolled instance UUID |
| `AIUDITOR_TEST_OUTBOUND_PURPOSES` | Comma-separated subset of approval, enforcement and audit |
| `AIUDITOR_TEST_OUTBOUND_TOKEN` | Secret bearer credential unique to the enrollment |
| `DATABASE_URL` | Existing owner database connection |

Once the host is present, missing or empty values report the setting name.
The scheduled fixture uses a disposable enrollment. No live endpoint or
credentials are activated by this prototype.

## Protocol

Testing outbound UDP reachability and recovery on TCP-only networks is an
explicit goal of #115. Each POST to `/test/aiuditor/v1/events` uses HTTP/3 over UDP 443. A timeout or
connection failure retries the same request using HTTPS on TCP 443. Both
verify the configured origin with TLS. Neither follows redirects. An HTTP
refusal leaves the operation pending for the next run.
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
the effect under (tenant, instance, operation) before returning a 2xx status.
A matching retry succeeds without repeating the effect. Reusing the same key
with different facts is a conflict. Only a 2xx response marks the corresponding
queue row delivered.

PR CI covers configuration, authorization, projections and transport selection.
Scheduled PostgreSQL CI runs `integration/test_outbound_postgres.py`
against a loopback peer on a shared ephemeral UDP/TCP port with a disposable
CA. Both listeners use the same named certificate with a noncritical IP
subject alternative name for 127.0.0.1. It exercises the internal relay, QUIC, loss of UDP, a lost reply after
commit, reconnect and revoked enrollment. The test peer is the only listener.
This verifies a prototype in isolation and does not establish live reachability.
