# kiskadee

Rules learned from review, each caught in two separate reviews before it became a rule.

- Apply every authz or validation check on every path that reaches the effect (a target named or not, mint or call), and test the path without the input.
- When a change touches a behavior an Edge Cases row covers, update that row's test, or the row itself, in the same change.
- Every Edge Cases row marked `handle` gets a test that fails without it, in the same change.
- Derive every name, hash or key for a path from one shared normalizing helper; never hash a raw spelling.
- Turn an error into a fallback or success only for the one error that fallback is for; report every other error.
- A security doc or Edge Cases row claims only what the code enforces against a same-user process, and names the limit next to the claim.
- Every exit path of an audited operation, errors and disconnects included, writes its Ledger outcome before returning.
