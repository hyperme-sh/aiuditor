# Runtime image references

Admission and sandbox HTTP payloads carry the approved runtime reference in
`runtime_image_ref`. Configure `AIUDITOR_RUNTIME_IMAGE_REPOSITORIES` as a JSON list
of exact approved registry/repository names. Channels require an explicit tag
and a valid repository policy. AIuditor records the submitted reference
without pulling the image.

The stored target and its canonical hash use `runtime_image_digest`.
The admission still binds the tenant, assigned job and device, model file
hash, configuration hash and human approval.

Sustained lab measurements carry `image_ref` over HTTP. Their stored
measurements and versioned events retain `image_digest`, including when the
recorded reference is a tag.

The `audchannel` cases in the owner PostgreSQL harness cover channel
creation, replay and cross-tenant refusal. The central nightly batch runs
those cases.
