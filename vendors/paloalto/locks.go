package paloalto

import (
	"regexp"
	"strings"
)

// Candidate probes run in operational mode on a single-system firewall.
const (
	ConfigLockCommand    = "show config-locks"
	CommitLockCommand    = "show commit-locks"
	CandidateDiffCommand = "show config diff"
)

var (
	lockAdmin   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,63}$`)
	lockVersion = regexp.MustCompile(`^(11\.[12]|12\.1)\.[0-9]+(-h[0-9]+)?$`)
)

// CandidateIdentity restricts native locking to known single-system releases.
// The prompt must identify the administrator used for commit-lock removal.
func CandidateIdentity(prompt, info string) (admin, version string, ok bool) {
	admin, host, found := strings.Cut(strings.TrimSpace(prompt), "@")
	if !found || !lockAdmin.MatchString(admin) || len(host) < 2 || !strings.HasSuffix(host, ">") || strings.ContainsAny(host, " @\t\r\n") {
		return "", "", false
	}
	var single bool
	for line := range strings.SplitSeq(info, "\n") {
		k, v, found := strings.Cut(strings.TrimSpace(line), ":")
		if !found {
			continue
		}
		switch k {
		case "sw-version":
			if version != "" || !lockVersion.MatchString(strings.TrimSpace(v)) {
				return "", "", false
			}
			version = strings.TrimSpace(v)
		case "multi-vsys":
			if single || strings.TrimSpace(v) != "off" {
				return "", "", false
			}
			single = true
		}
	}
	return admin, version, single && version != ""
}

// OwnsCandidateLock requires the authenticated administrator and exact
// private comment on the same row. Partial or duplicated comments cannot
// authorize a commit or the removal of a lock.
func OwnsCandidateLock(listing, admin, token string) bool {
	if !lockAdmin.MatchString(admin) || token == "" || strings.Count(listing, token) != 1 {
		return false
	}
	for line := range strings.SplitSeq(listing, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == admin && fields[len(fields)-1] == token {
			return true
		}
	}
	return false
}

// CandidateEditReason identifies a common reviewed operation that the
// connector cannot submit. Keep the placement command in the manual plan.
func CandidateEditReason(text string) string {
	if strings.HasPrefix(strings.TrimSpace(text), "move ") {
		return "candidate_move_unsupported"
	}
	return ""
}
