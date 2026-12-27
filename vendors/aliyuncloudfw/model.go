package aliyuncloudfw

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Target binds an operation to one account, region, boundary, table and direction.
type Target struct {
	ID         string `json:"id" yaml:"id"`
	AccountID  string `json:"account_id" yaml:"account_id"`
	Region     string `json:"region" yaml:"region"`
	Boundary   string `json:"boundary" yaml:"boundary"`
	ResourceID string `json:"resource_id,omitempty" yaml:"resource_id,omitempty"`
	Direction  string `json:"direction,omitempty" yaml:"direction,omitempty"`
	IPVersion  string `json:"ip_version" yaml:"ip_version"`
}

// Validate checks that the target identifies a single supported policy table.
func (t Target) Validate() error {
	if t.ID == "" || t.AccountID == "" || t.Region == "" || !slices.Contains([]string{"4", "6"}, t.IPVersion) {
		return fmt.Errorf("cloudfw: incomplete target identity or invalid IP version")
	}
	for _, s := range []string{t.ID, t.AccountID, t.Region, t.ResourceID} {
		if strings.ContainsAny(s, "\n\r\x00") {
			return fmt.Errorf("cloudfw: invalid target identity")
		}
	}
	switch t.Boundary {
	case "internet":
		if t.ResourceID != "" || (t.Direction != "in" && t.Direction != "out") {
			return fmt.Errorf("cloudfw: internet target requires in/out direction and no resource ID")
		}
	case "vpc":
		if t.ResourceID == "" || (t.Direction != "" && t.Direction != "both") || t.IPVersion != "4" {
			return fmt.Errorf("cloudfw: VPC requires an IPv4 ACL group")
		}
	case "nat":
		if t.ResourceID == "" || t.Direction != "out" || t.IPVersion != "4" {
			return fmt.Errorf("cloudfw: NAT requires an outbound IPv4 gateway")
		}
	default:
		return fmt.Errorf("cloudfw: unknown boundary %q", t.Boundary)
	}
	return nil
}

// Rule preserves the provider's ACL selector types, action, times and priority.
type Rule struct {
	UUID              string          `json:"uuid,omitempty"`
	Description       string          `json:"description,omitempty"`
	Source            string          `json:"source"`
	SourceType        string          `json:"source_type"`
	Destination       string          `json:"destination"`
	DestinationType   string          `json:"destination_type"`
	DestPort          string          `json:"dest_port,omitempty"`
	DestPortType      string          `json:"dest_port_type,omitempty"`
	DestPortGroup     string          `json:"dest_port_group,omitempty"`
	Proto             string          `json:"proto"`
	Action            string          `json:"action"`
	Release           string          `json:"release"`
	RepeatType        string          `json:"repeat_type,omitempty"`
	RepeatStartTime   string          `json:"repeat_start_time,omitempty"`
	RepeatEndTime     string          `json:"repeat_end_time,omitempty"`
	DomainResolveType string          `json:"domain_resolve_type,omitempty"`
	Applications      []string        `json:"applications,omitempty"`
	Order             int             `json:"order,omitempty"`
	StartTime         int64           `json:"start_time,omitempty"`
	EndTime           int64           `json:"end_time,omitempty"`
	HitTimes          int64           `json:"hit_times,omitempty"`
	HitLastTime       int64           `json:"hit_last_time,omitempty"`
	RepeatDays        []int64         `json:"repeat_days,omitempty"`
	Unsupported       []string        `json:"unsupported,omitempty"`
	Raw               json.RawMessage `json:"raw,omitempty"`
}

// Book is a static or dynamically populated provider address or port book.
type Book struct {
	UUID        string          `json:"uuid,omitempty"`
	Name        string          `json:"name"`
	Type        string          `json:"type"`
	Description string          `json:"description,omitempty"`
	Members     []string        `json:"members,omitempty"`
	Dynamic     bool            `json:"dynamic,omitempty"`
	Raw         json.RawMessage `json:"raw,omitempty"`
}

// Protection records the provider's evidence of traffic protection.
type Protection struct {
	// ParentID binds a NAT proxy to its gateway, a CEN firewall to its
	// group, or a diversion policy to its transit firewall.
	ParentID   string `json:"parent_id,omitempty"`
	ResourceID string `json:"resource_id,omitempty"`
	Address    string `json:"address,omitempty"`
	Region     string `json:"region,omitempty"`
	Status     string `json:"status"`
}

// NATMapping is a read-only VPC gateway translation, not a Cloud Firewall ACL rule.
type NATMapping struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"`
	Source       string `json:"source,omitempty"`
	Destination  string `json:"destination,omitempty"`
	ExternalIP   string `json:"external_ip,omitempty"`
	ExternalPort string `json:"external_port,omitempty"`
	InternalIP   string `json:"internal_ip,omitempty"`
	InternalPort string `json:"internal_port,omitempty"`
	Protocol     string `json:"protocol,omitempty"`
	Status       string `json:"status,omitempty"`
}

// Snapshot binds the observed policy, address books and coverage evidence to the target.
type Snapshot struct {
	Target      Target       `json:"target"`
	Rules       []Rule       `json:"rules,omitempty"`
	Books       []Book       `json:"books,omitempty"`
	Complete    bool         `json:"complete"`
	Protected   bool         `json:"protected"`
	EngineMode  string       `json:"engine_mode,omitempty"`
	StrictEIPs  []string     `json:"strict_eips,omitempty"`
	Protection  []Protection `json:"protection,omitempty"`
	NATMappings []NATMapping `json:"nat_mappings,omitempty"`
	ObservedAt  time.Time    `json:"observed_at,omitzero"`
}

// Operation is one typed API change. Ref names a new resource, and $ref binds to its create response.
type Operation struct {
	Verb   string `json:"verb"`
	Kind   string `json:"kind"`
	Ref    string `json:"ref,omitempty"`
	UUID   string `json:"uuid,omitempty"`
	Before string `json:"before,omitempty"`
	Rule   *Rule  `json:"rule,omitempty"`
	Book   *Book  `json:"book,omitempty"`
}

// Script is an ordered set of changes scoped to a single target.
type Script struct {
	Target     Target      `json:"target"`
	Operations []Operation `json:"operations"`
}

// Intent states the exact traffic and desired first-match result of a work order.
type Intent struct {
	Source          string `json:"source"`
	Destination     string `json:"destination"`
	Service         string `json:"service"`
	Action          string `json:"action"`
	Description     string `json:"description,omitempty"`
	RequireExplicit bool   `json:"require_explicit,omitempty"`
	// OverrideDeny authorizes exceptions to explicit first-match drops for this exact scope.
	OverrideDeny bool `json:"override_deny,omitempty"`
}

// Decision reports all first matches in the requested traffic space.
type Decision struct {
	Verdict  string   `json:"verdict"`
	Matches  []string `json:"matches,omitempty"`
	Possible []string `json:"possible,omitempty"`
	Default  bool     `json:"default,omitempty"`
	Reason   string   `json:"reason,omitempty"`
}
