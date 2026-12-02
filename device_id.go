package firemon

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"
)

// ManagementID returns the netops device ID for a physical management address.
// IPv4-mapped IPv6 addresses share their IPv4 ID. Scoped IPv6 addresses
// retain the interface distinction even when a zone is not a valid netops ID.
// An invalid address has no ID.
func ManagementID(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	addr = addr.Unmap()
	if addr.Zone() != "" {
		sum := sha256.Sum256([]byte(addr.String()))
		return "ipv6-" + hex.EncodeToString(sum[:])
	}
	id := addr.String()
	if strings.HasPrefix(id, ":") {
		return addr.StringExpanded() // netops IDs start with a letter or digit
	}
	return id
}
