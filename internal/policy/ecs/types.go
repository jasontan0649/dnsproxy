package ecs

// Profile selects an optimization profile. SourceScope is retained explicitly
// in the external schema, but outgoing ECS queries require it to be zero.
type Profile struct {
	OptimizationProfile string `json:"optimization_profile"`
	SourceScope         uint8  `json:"source_scope"`
}

// OptimizationProfile defines the subnet prefix lengths to advertise for each
// address family. The balanced defaults are IPv4 /24 and IPv6 /64.
type OptimizationProfile struct {
	IPv4Prefix uint8 `json:"ipv4_prefix"`
	IPv6Prefix uint8 `json:"ipv6_prefix"`
}

// DomainRule maps an exact domain or a domain suffix to a named ECS profile.
// Suffix matching includes the apex domain and its subdomains.
type DomainRule struct {
	Domain  string `json:"domain"`
	Match   string `json:"match"`
	Profile string `json:"profile"`
}

type profilesDocument struct {
	Profiles map[string]Profile `json:"profiles"`
}

type optimizationProfilesDocument struct {
	Profiles map[string]OptimizationProfile `json:"profiles"`
}

type domainProfilesDocument struct {
	Rules []DomainRule `json:"rules"`
}

// FilePaths identifies the external JSON policy files. Paths are resolved by
// the application relative to the active YAML configuration file.
type FilePaths struct {
	Profiles             string
	OptimizationProfiles string
	DomainProfiles       string
}

// ClientSubnetMode controls where an outbound ECS option is sourced.
type ClientSubnetMode string

const (
	// ModePeer derives ECS from the actual connected client's IP address.
	ModePeer ClientSubnetMode = "peer"
	// ModeRequest accepts a supplied ECS option only from a trusted client CIDR.
	ModeRequest ClientSubnetMode = "request"
	// ModeDisabled strips supplied ECS options and never injects one.
	ModeDisabled ClientSubnetMode = "disabled"
)

// PolicyOptions configures ECS source selection and trusted request clients.
type PolicyOptions struct {
	ClientSubnetMode   ClientSubnetMode
	TrustedClientCIDRs []string
}
