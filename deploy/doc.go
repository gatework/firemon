// Package deploy applies verified access and cleanup plans to a physical
// firewall. [CheckPlan] requires proof for the complete request. [Deployer.Deploy]
// requires a review and an explicit confirmation of its digest.
//
// A [Guard] leases the device across baseline checks, writes, readback and
// persistence. A candidate platform confirms its commit before readback.
// A platform with a separate startup configuration saves on the same session
// after its running configuration matches the predicted result and the
// session still has the required HA role.
//
// [Executions] journals command progress and keeps a [Receipt] across calls.
// [PreviousReview] reads the outcome of a reviewed script without logging in.
// Inventory aliases share command history at the same management address.
// A different approval cannot claim a receipt for the same commands.
// A previous physical write with an unconfirmed result requires reconciliation.
// Snapshot and environment publication use the same verified running
// configuration. Their outcomes are independent of device persistence.
package deploy
