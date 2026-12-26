package firemon

// DeploymentProfile describes a physical platform's deployment contract.
// The zero value does not authorize any device operation.
type DeploymentProfile struct {
	// Platform is the inventory and transport identity. Empty means unsupported.
	Platform string
	// CandidateBoundary terminates an isolated atomic batch. An empty boundary
	// on a supported platform means commands update the running configuration.
	CandidateBoundary string
	// OptionalVersion allows an omitted baseline version only when live
	// observations agree on the version pinned by the deployment receipt.
	OptionalVersion bool
}
