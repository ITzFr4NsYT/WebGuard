package validation

import "net/netip"

// IPReason is a stable explanation for why an address is not permitted.
type IPReason string

const (
	IPReasonNone              IPReason = ""
	IPReasonInvalid           IPReason = "INVALID_IP"
	IPReasonUnspecified       IPReason = "UNSPECIFIED"
	IPReasonLoopback          IPReason = "LOOPBACK"
	IPReasonPrivate           IPReason = "PRIVATE"
	IPReasonUniqueLocal       IPReason = "UNIQUE_LOCAL"
	IPReasonLinkLocal         IPReason = "LINK_LOCAL"
	IPReasonMulticast         IPReason = "MULTICAST"
	IPReasonReserved          IPReason = "RESERVED"
	IPReasonDocumentation     IPReason = "DOCUMENTATION"
	IPReasonBenchmark         IPReason = "BENCHMARK"
	IPReasonCarrierGradeNAT   IPReason = "CARRIER_GRADE_NAT"
	IPReasonMetadata          IPReason = "CLOUD_METADATA"
	IPReasonBlockedIPv4Mapped IPReason = "IPV4_MAPPED_BLOCKED"
)

// IPClassification is the deterministic policy result for one textual IP
// address. Address is the canonical, unmapped address when the input is valid.
type IPClassification struct {
	Address    netip.Addr
	Normalised string
	Allowed    bool
	Reason     IPReason
}

var (
	ipv4CarrierGradeNAT = netip.MustParsePrefix("100.64.0.0/10")
	ipv4Documentation   = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
	}
	ipv4Benchmark = netip.MustParsePrefix("198.18.0.0/15")
	ipv4Reserved  = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	ipv6Documentation = []netip.Prefix{
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("3fff::/20"),
	}
	ipv6Benchmark = netip.MustParsePrefix("2001:2::/48")
	ipv6Public    = netip.MustParsePrefix("2000::/3")
	ipv6Reserved  = []netip.Prefix{
		netip.MustParsePrefix("::/96"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("100::/64"),
		netip.MustParsePrefix("100:0:0:1::/64"),
		netip.MustParsePrefix("2001::/23"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("5f00::/16"),
	}
	metadataAddresses = []netip.Addr{
		netip.MustParseAddr("100.100.100.200"),
		netip.MustParseAddr("169.254.169.254"),
		netip.MustParseAddr("169.254.170.2"),
		netip.MustParseAddr("fd00:ec2::254"),
		netip.MustParseAddr("fd20:ce::254"),
	}
)

// ClassifyIP parses, normalises, and determines whether an IP address is safe
// for public outbound scanning. It performs no DNS or network operations.
func ClassifyIP(raw string) IPClassification {
	address, err := netip.ParseAddr(raw)
	if err != nil || address.Zone() != "" {
		return blockedClassification(netip.Addr{}, IPReasonInvalid)
	}

	wasIPv4Mapped := address.Is4In6()
	address = address.Unmap()

	reason := classifyAddress(address)
	if reason == IPReasonNone {
		return IPClassification{
			Address:    address,
			Normalised: address.String(),
			Allowed:    true,
			Reason:     IPReasonNone,
		}
	}
	if wasIPv4Mapped {
		reason = IPReasonBlockedIPv4Mapped
	}

	return blockedClassification(address, reason)
}

func classifyAddress(address netip.Addr) IPReason {
	if containsAddress(metadataAddresses, address) {
		return IPReasonMetadata
	}
	if address.IsUnspecified() {
		return IPReasonUnspecified
	}
	if address.IsLoopback() {
		return IPReasonLoopback
	}
	if address.Is4() {
		return classifyIPv4(address)
	}
	return classifyIPv6(address)
}

func classifyIPv4(address netip.Addr) IPReason {
	if address.IsPrivate() {
		return IPReasonPrivate
	}
	if ipv4CarrierGradeNAT.Contains(address) {
		return IPReasonCarrierGradeNAT
	}
	if address.IsLinkLocalUnicast() {
		return IPReasonLinkLocal
	}
	if address.IsMulticast() {
		return IPReasonMulticast
	}
	if containsPrefix(ipv4Documentation, address) {
		return IPReasonDocumentation
	}
	if ipv4Benchmark.Contains(address) {
		return IPReasonBenchmark
	}
	if containsPrefix(ipv4Reserved, address) {
		return IPReasonReserved
	}
	return IPReasonNone
}

func classifyIPv6(address netip.Addr) IPReason {
	if address.IsPrivate() {
		return IPReasonUniqueLocal
	}
	if address.IsLinkLocalUnicast() {
		return IPReasonLinkLocal
	}
	if address.IsMulticast() {
		return IPReasonMulticast
	}
	if containsPrefix(ipv6Documentation, address) {
		return IPReasonDocumentation
	}
	if ipv6Benchmark.Contains(address) {
		return IPReasonBenchmark
	}
	if containsPrefix(ipv6Reserved, address) {
		return IPReasonReserved
	}
	// The IANA global-unicast allocation is currently 2000::/3. Failing
	// closed outside it prevents reserved and deprecated local-use space from
	// becoming reachable when the special-purpose registry changes.
	if !ipv6Public.Contains(address) {
		return IPReasonReserved
	}
	return IPReasonNone
}

func blockedClassification(address netip.Addr, reason IPReason) IPClassification {
	normalised := ""
	if address.IsValid() {
		normalised = address.String()
	}
	return IPClassification{
		Address:    address,
		Normalised: normalised,
		Allowed:    false,
		Reason:     reason,
	}
}

func containsPrefix(prefixes []netip.Prefix, address netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func containsAddress(addresses []netip.Addr, address netip.Addr) bool {
	for _, candidate := range addresses {
		if candidate == address {
			return true
		}
	}
	return false
}
