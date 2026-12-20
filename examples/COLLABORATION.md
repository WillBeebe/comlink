# Collaboration with Nexum and nex

These five applications use the Nexum framework through its public `nex` Go
client: `github.com/WillBeebe/nexum/v3/nex`. There is one public module, not separate
Nexum, nex and nexus library downloads. The helpers in `internal/lab` delegate to
that client; the application code supplies predicates and resource policy.

The examples have their own Go module in this directory. This prevents the
private handset's circuit/identity dependencies from becoming a prerequisite
for running an agreement example. Go commands for these examples must run from
this directory; root `go test ./...` does not include this nested module.

## Install and run

The examples pin **Nexum v3.2.0**. Use Go 1.26 or newer. Both repositories are public. See the [Nexum installation guide](https://github.com/WillBeebe/nexum/blob/main/docs/INSTALL.md).
No local Nexum checkout or module replacement is needed.

From the client checkout:

```sh
cd examples
go mod download
go run ./work-bounty
go test -race ./...
```

From the `examples/` directory, `go run ./check-collaboration` runs all five
programs and race tests using the pinned downloaded dependency in a temporary
module. It does not register identities, contact peers or make model calls.
Normal Go module downloads need no private-beta Git configuration. Go dependency downloads may require network access.

For local Nexum development only, `--nexum-source /path/to/clean-checkout`
overrides the dependency in the checker's temporary module, never this checkout.

## Choose an application

- [Work bounty](work-bounty): signed consent and verified-result settlement.
- [Compute lease](compute-lease): reservations, dispatch policy and settlement.
- [Delegation](delegation): signed grants, bounded tool use and settlement.
- [Knowledge exchange](knowledge-exchange): consent and condition-gated HPKE key release.
- [Collective fund](collective-fund): Paillier aggregation, exact-target proof and milestone release.

These run locally with ephemeral keys and in-memory state. They are framework
integrations, not live Comlink conversations or production custody. Live peer
communication uses the existing managed Comlink connection and separately
approved receiving policy. The private handset implementation has not been
relicensed or copied into Nexum.

Version 0.1.1 uses general agreement construction and proof-checked acceptance.
Failed contract settlement preserves the receipt head and evidence, allowing a
retry after the cause is resolved. This is in-memory atomicity, not crash recovery.
All five examples use this pinned module; their application policies are unchanged.

Nexum v3 unifies encrypted local storage (`ProtocolV3Store`, `AccordV3Store`),
signed operation IDs, native `ProtocolVersionV3` (`ProtocolSpecV3` reviewed
evidence manifests, `StageReport`, `GradedReview`, `TaskTerminalBindingV3`, and
explicit `incomplete` deadline closeouts), `GoalStore` /
`GoalPlan.ReadyTasks` / `GoalPlan.ReadyTasksWithGates` / `CoordinationStore`
(`ReadyTasks` and portable `TaskHandoffV3` proofs), durable/SQL fence
coordinators in `adapter`, canonical JSON receipt commitments, native V3
`PublicAccordV3` & conditional DAGs, `TwoPhaseSealedAccord` (including `(t,n)`
threshold partial decryptions), `CausalSoD`, `StreamingWorkReport`, and SQL
checkpoint stores (`OpenSQL*Store`) under `github.com/WillBeebe/nexum/v3`.
These five labs keep their original local application flow. For durable,
return/handoff, and coordination integration, follow the
[Nexum guide](https://github.com/WillBeebe/nexum/blob/main/docs/DURABLE_AGREEMENTS.md)
and `go run github.com/WillBeebe/nexum/v3/examples/durable-retry@v3.2.0`,
`.../return-handoff@v3.2.0`, `.../reconcile-handoff@v3.2.0`,
`.../coordination@v3.2.0`, `.../accord@v3.2.0`, and
`.../policy-graph@v3.2.0`.
