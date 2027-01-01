# Owner-attested client machines

Plane #151 uses the existing Ed25519 proof format, nonce window, rotation overlap,
short-lived token format and durable authority rows. It calls `client-bind`,
`client-token` and `client-introspect` below `/api/v1/aiuditor/machine` using the
existing authenticated control-plane identity. These are internal attestation
operations, not mobile-facing APIs. The plane must recheck the current owner,
tenant, device and enrollment before each operation.

`client-configuration` returns the existing authority/control-plane identifiers
plus `client_policy: owner-attested-v1`. Consumers must check this capability
before enrollment. The immutable policy is set by the authenticated plane at
first binding. Ordinary host bind/token, direct renew, host introspection and
contract-token operations cannot use or convert a client identity. Host behavior
and its wire format remain unchanged. The existing revoke operation retires both
kinds of identity. No new manual credentials or signing releases are introduced.

Unit tests exercise real signatures, replay, key rotation, lost-response retry,
policy separation and expiry. Route tests substitute an in-memory SQL transaction
and authenticated-plane lookup; they do not establish deployed service behavior.

## Machine proof algorithms

Version 1 accepts an optional `algorithm`. Omission and explicit `Ed25519`
use the original signed bytes. New clients can select `ML-DSA-65` for a
pure ML-DSA signature with an empty context. Encode raw bytes in canonical
standard base64 with padding.

| Algorithm | Public key bytes | Signature bytes |
| --- | ---: | ---: |
| Ed25519 | 32 | 64 |
| ML-DSA-65 | 1952 | 3309 |

For rotation, sign with the current key and supply `next_public_key`.
Its algorithm defaults to the current one. To migrate from Ed25519, set
`next_algorithm` to `ML-DSA-65` and use the replacement key and algorithm
on subsequent requests. The overlap and lost-response retry rules still apply.

Append these UTF-8 fields to the original signed message after the
possibly empty next key and any contract ID, each prefixed by one LF.

1. Append `algorithm=ML-DSA-65` for an ML-DSA-65 signer.
2. Append `next_algorithm=<value>` whenever a non-null next algorithm is given.

Keep the original separators and add no final newline after an extension.
The verifier never retries with a different algorithm. This service change
does not switch existing clients. See [capability reviews](host-capabilities.md)
for how the same registered key signs calls.
