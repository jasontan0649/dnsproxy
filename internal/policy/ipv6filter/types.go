// Package ipv6filter implements response filtering for AAAA DNS queries.
package ipv6filter

// Rules is the JSON document used by the IPv6 filtering policy. IPv4 and IPv6
// entries accept either CIDR prefixes or individual IP addresses. CNAME rules
// match canonical CNAME targets by exact name or DNS-label-aware suffix.
type Rules struct {
	IPv4  []string     `json:"ipv4"`
	IPv6  []string     `json:"ipv6"`
	CNAME []DomainRule `json:"cname"`
}

// DomainRule identifies a CNAME target that should cause the related AAAA
// response to be suppressed.
type DomainRule struct {
	Domain string `json:"domain"`
	Match  string `json:"match"` // exact | suffix
}

type normalizedDomainRule struct {
	domain string
	match  string
}
