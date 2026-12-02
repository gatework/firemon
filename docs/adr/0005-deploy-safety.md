# 0005 — Deploy safety model

Status: accepted (2026-11-17)

## Decision

1. `change --plan` issues a portable `planfile` envelope for a complete policy change. The approval digest covers the physical target, access or cleanup recipe, baseline, expected result and both native command sequences. Environment-issued envelopes also bind the inventory identity, snapshot, parser inputs and SSH port. The private ledger retains the original model for later replay.
2. `change --show <ref>` opens an envelope, an issued digest or an execution ID offline. `change --apply <digest> --confirm <digest>` requires the exact envelope digest. SDK callers supply the decoded review and the independently approved digest in `deploy.Request`. The compiler reproduces the reviewed commands and rollback, and verifies the policy at execution time.
3. A renewable physical-device lease covers target checks, writes, readback, persistence and session close. StoneOS saves after exact running readback and a fresh HA role check. PAN-OS rechecks the configuration and role immediately before its single native commit. Known software versions must match. For a versionless PAN-OS set-format baseline, the first live version also binds the later reads.
4. Every accepted apply and verify receives its own execution ID. An unresolved write blocks subsequent changes on that member. `change --verify <attempt>` records a fresh observation against the original approval. A proved return to baseline permits another explicitly confirmed apply. An exact running read leaves a lost StoneOS save acknowledgement unresolved. A confirmed PAN-OS commit plus exact readback establishes persistence.
5. A successful environment-bound apply refreshes the shared configuration archive. The receipt records this outcome separately. Previously sent commands, including those in older journals, remain visible across inventory aliases. A historical command record without persistence evidence requires reconciliation.
6. The operator can inspect the rollback under the original approval. Recovery retains the original device and journal evidence alongside each subsequent read.
