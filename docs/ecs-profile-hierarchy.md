# Domain-Based ECS Profile Hierarchy

DNS Proxy sends EDNS Client Subnet only for domains explicitly listed in
`domain-ecs-profiles.json`. There is no default ECS Profile and no default ECS
Optimized Profile. A query that does not match a domain rule has any incoming
ECS option stripped and is forwarded to the upstream resolver without ECS.

The legacy `default_profile` argument/configuration value is retained only for
backward compatibility; it is ignored and does not select or inject ECS.

## Reference chain

```text
Domain rule
  ├── profile_type: ecs_profile
  │     └── ECS Profile
  │           └── ecs_ip: 159.1.1.1
  │
  └── profile_type: ecs_optimized_profile
        └── ECS Optimized Profile
              ├── ecs_profile: TM-Unifi
              ├── ipv4_prefix: 32
              └── ipv6_prefix: 128
                    └── ECS Profile: TM-Unifi
                          └── ecs_ip: 159.1.1.1
```

## Example configuration

`ecs-profiles.json` contains only the static ECS source addresses you intend to
use. Each profile identifies exactly one public IPv4 or IPv6 address:

```json
{
  "profiles": {
    "TM-Unifi": {
      "ecs_ip": "159.1.1.1",
      "source_scope": 0
    }
  }
}
```

`ecs-optimization-profiles.json` is optional. Create an optimized profile only
when a selected domain needs a prefix shorter than the complete ECS address:

```json
{
  "profiles": {
    "TM-Unifi-Optimized": {
      "ecs_profile": "TM-Unifi",
      "ipv4_prefix": 32,
      "ipv6_prefix": 128
    }
  }
}
```

`domain-ecs-profiles.json` maps only the domains that should send ECS. A suffix
rule accepts either `txrjy.com` with `"match": "suffix"` or the wildcard
spelling `*.txrjy.com` with suffix matching. Both cover the apex domain and
its subdomains:

```json
{
  "rules": [
    {
      "domain": "*.txrjy.com",
      "match": "suffix",
      "profile_type": "ecs_optimized_profile",
      "profile": "TM-Unifi-Optimized"
    }
  ]
}
```

For a direct ECS Profile mapping, set `profile_type` to `ecs_profile` and set
`profile` to the ECS Profile name. For an optimized mapping, set
`profile_type` to `ecs_optimized_profile` and set `profile` to the ECS
Optimized Profile name.

## Selection and precedence

1. Exact domain rules take precedence over suffix rules.
2. Among matching suffix rules, the longest suffix wins.
3. A matching domain rule overrides peer-derived ECS and any ECS option
   submitted by a trusted DNS client.
4. A direct ECS Profile advertises its complete address (`/32` for IPv4 or
   `/128` for IPv6).
5. An ECS Optimized Profile applies its family-specific prefix length to the
   referenced ECS Profile address before advertising it.
6. If no domain rule matches, the proxy removes any client-supplied ECS and
   sends no ECS option upstream. No peer address or default profile is used.
7. The global `disabled` mode remains a kill switch and suppresses ECS even for
   mapped domains.

Static ECS source addresses are validated as public unicast IPv4 or IPv6
addresses. ECS query source scope remains zero.
