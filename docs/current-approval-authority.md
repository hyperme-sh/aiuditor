# Current approval authority

Set `AIUDITOR_TENANCY_PLANE_URL` to the HTTPS origin of a Plane deployment
with [the tenant-authority API](https://github.com/hyperme-sh/plane/pull/20).
Set `USER_SCOPED_AUTHORITY_REQUIRED=1` so approval decisions continue to use
User's scoped policy. Set `AIUDITOR_TENANCY_PLANE_CA_FILE` if the Plane uses a
private CA. AIuditor forwards the verified tenant session and a matching
tenant header. It requires a version 1 response for the same tenant and
subject with all of `tenant_active`, `member_active` and `approval_allowed`
set to true. AIuditor reads current facts for each decision without caching.
Denial or an unavailable Plane stops the decision.

The direct User adapter with only `USER_SCOPED_AUTHORITY_REQUIRED=1` uses User's
`approval.resolve` check directly. Its reply binds nonce, action, tenant and
subject. Configure `USER_AUTHORITY_URL` and the optional private
`USER_AUTHORITY_CA_FILE` for User, including organization authority actions.
Verify the intended approvers under User's scoped policy before switching
a deployment that relies on legacy auditor-only grants. This adapter alone
cannot authorize SQL tenant access. Configure Plane for the live partition
check described in the [data plane API](data-plane-api.md).

The existing local interactive authentication, account classification, witness
write refusal and human-subject checks still run first. The explicit TEST waiver
for unclassified interactive accounts remains separate; machine/IR/service
credentials cannot acquire human approval authority. Missing or unavailable owner
authority, redirects and malformed facts fail closed.

The canonical Hyperme.sh network admin can resolve within its active tenant
without being assigned a substitute tenant admin/auditor role. Other-network,
other-org and inactive isolation authority does not grant that scope. This mode
is activated only with the coordinated canonical TEST generation; merging or
publishing is not shared caller acceptance.

Without scoped HTTP authority, human decisions return HTTP 503. Configure
the authority before shifting traffic. AIuditor no longer looks up roles in
local directory tables. The store's partition inventory conveys no authority.
