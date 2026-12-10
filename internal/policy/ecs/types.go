package ecs

// Profile identifies a single static ECS source address. OptimizationProfile
// is retained only for backward compatibility with older peer-derived rules;
// new configurations should provide ECSIP and scope it through domain rules.
type Profile struct {
	ECSIP               string `json:"ecs_ip,omitempty"`
	OptimizationProfile string `json:"optimization_profile,omitempty"`
	SourceScope         uint8  `json:"source_scope"`
}

// OptimizationProfile defines source prefix lengths and optionally references
// the ECS Profile that supplies the static source address. ECSProfile is
// required when a domain rule selects this as an ECS Optimized Profile.
type OptimizationProfile struct {
	ECSProfile string `json:"ecs_profile,omitempty"`
	IPv4Prefix uint8  `json:"ipv4_prefix"`
	IPv6Prefix uint8  `json:"ipv6_prefix"`
}

// DomainRule explicitly enables ECS for an exact domain or domain suffix by
// selecting an ECS Profile or ECS Optimized Profile. Unmatched domains get no ECS.
// For suffix rules, both "txrjy.com" and "*.txrjy.com" are accepted.
type DomainRule struct {
	Domain      string `json:"domain"`
	Match       string `json:"match"`
	Profile     string `json:"profile"`
	ProfileType string `json:"profile_type,omitempty"`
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
