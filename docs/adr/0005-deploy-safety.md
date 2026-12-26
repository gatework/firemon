# 0005 — Deploy safety model

Status: accepted (2026-11-17)

## Decision

1. `change --plan` issues a portable `planfile` envelope for a complete policy change. The approval digest covers the physical target, access or cleanup recipe, baseline, expected result and both native command sequences. Environment-issued envelopes also bind the inventory identity, snapshot, parser inputs and SSH port. The private ledger retains the original model for later replay.
2. `change --show <ref>` opens an envelope, an issued digest or an execution ID offline. `change --apply <digest> --confirm <digest>` requires the exact envelope digest. SDK callers supply the decoded review and the independently approved digest in `deploy.Request`. The compiler reproduces the reviewed commands and rollback, and verifies the policy at execution time.
3. A renewable physical-device lease covers target checks, writes, readback, persistence and session close. StoneOS saves after exact running readback and a fresh HA role check. PAN-OS rechecks the configuration and role immediately before its single native commit. Known software versions must match. For a versionless PAN-OS set-format baseline, the first live version also binds the later reads.
4. Every accepted apply and verify receives its own execution ID. An unresolved write blocks subsequent changes on that member. `change --verify <attempt>` records a fresh observation against the original approval. A proved return to baseline permits another explicitly confirmed apply. An exact running read leaves a lost StoneOS save acknowledgement unresolved. A confirmed PAN-OS commit plus exact readback establishes persistence.
5. A successful environment-bound apply refreshes the shared configuration archive. The receipt records this outcome separately. Previously sent commands, including those in older journals, remain visible across inventory aliases. A historical command record without persistence evidence requires reconciliation.
6. The operator can inspect the rollback under the original approval. Recovery retains the original device and journal evidence alongside each subsequent read.

## Shared execution journal

The CLI uses `deploy.NewDeferred` to load the approved model and credentials after the history check. The SDK may supply these resources directly through `deploy.New`. Both require a checked review, a durable journal and a renewable physical lease. Use one private journal and lease directory across writers. A bound review also fixes the inventory identity used for authorization and the observation source that must be refreshed.

1. Record an attempt and take the lock for the normalized management address. Check the pending owner and the prior execution for the exact baseline and script. Before accepting a new write on a member for the first time, check older SDK and batch files for untracked writes. Stop older writers before this transition.
2. Under the lease, check the live member, role, software version, baseline and policy proof. Before dispatch, checkpoint the invocation, establish the pending owner, save the shared receipt, journal the intent in both command logs and mark the observation sources pending. Never resend a partial script.
3. Preserve readback, persistence and publication outcomes independently. A local settlement failure leaves a recoverable attempt. Only the owner or a verification of that exact original apply can clear the marker. A repeat gets its own invocation ID.
4. `Deployer.Verify` reads the original attempt from the journal. It sends no configuration commands. The exact baseline can be recognized even after a ticket expires. The expected configuration still requires proof at the observation time and the original persistence acknowledgement. A different result leaves the member blocked.

Historical approvals remain inspectable. Complete outstanding reconciliation under the original model before upgrading. A pre-marker write without an authenticated attempt requires operator reconciliation.
