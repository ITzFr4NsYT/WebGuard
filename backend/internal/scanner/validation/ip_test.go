package validation

import (
	"net/netip"
	"testing"
)

func TestClassifyBlockedIPv4Ranges(t *testing.T) {
	tests := []struct {
		name    string
		address string
		reason  IPReason
	}{
		{name: "unspecified", address: "0.0.0.0", reason: IPReasonUnspecified},
		{name: "this network", address: "0.1.2.3", reason: IPReasonReserved},
		{name: "loopback", address: "127.255.255.254", reason: IPReasonLoopback},
		{name: "private ten", address: "10.0.0.1", reason: IPReasonPrivate},
		{name: "private one seventy two", address: "172.31.255.254", reason: IPReasonPrivate},
		{name: "private one ninety two", address: "192.168.1.1", reason: IPReasonPrivate},
		{name: "carrier grade NAT lower boundary", address: "100.64.0.0", reason: IPReasonCarrierGradeNAT},
		{name: "carrier grade NAT upper boundary", address: "100.127.255.255", reason: IPReasonCarrierGradeNAT},
		{name: "Alibaba cloud metadata", address: "100.100.100.200", reason: IPReasonMetadata},
		{name: "link local", address: "169.254.1.1", reason: IPReasonLinkLocal},
		{name: "cloud metadata", address: "169.254.169.254", reason: IPReasonMetadata},
		{name: "container credential metadata", address: "169.254.170.2", reason: IPReasonMetadata},
		{name: "multicast", address: "239.255.255.250", reason: IPReasonMulticast},
		{name: "protocol assignments", address: "192.0.0.8", reason: IPReasonReserved},
		{name: "deprecated relay anycast", address: "192.88.99.1", reason: IPReasonReserved},
		{name: "future use", address: "240.0.0.1", reason: IPReasonReserved},
		{name: "limited broadcast", address: "255.255.255.255", reason: IPReasonReserved},
		{name: "documentation one", address: "192.0.2.1", reason: IPReasonDocumentation},
		{name: "documentation two", address: "198.51.100.1", reason: IPReasonDocumentation},
		{name: "documentation three", address: "203.0.113.1", reason: IPReasonDocumentation},
		{name: "benchmark lower boundary", address: "198.18.0.0", reason: IPReasonBenchmark},
		{name: "benchmark upper boundary", address: "198.19.255.255", reason: IPReasonBenchmark},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assertBlocked(t, test.address, test.reason)
		})
	}
}

func TestClassifyBlockedIPv6Ranges(t *testing.T) {
	tests := []struct {
		name    string
		address string
		reason  IPReason
	}{
		{name: "unspecified", address: "::", reason: IPReasonUnspecified},
		{name: "loopback", address: "::1", reason: IPReasonLoopback},
		{name: "unique local lower half", address: "fc00::1", reason: IPReasonUniqueLocal},
		{name: "unique local upper half", address: "fd12:3456:789a::1", reason: IPReasonUniqueLocal},
		{name: "AWS cloud metadata", address: "fd00:ec2::254", reason: IPReasonMetadata},
		{name: "Google cloud metadata", address: "fd20:ce::254", reason: IPReasonMetadata},
		{name: "link local", address: "fe80::1", reason: IPReasonLinkLocal},
		{name: "deprecated site local", address: "fec0::1", reason: IPReasonReserved},
		{name: "reserved high local", address: "fe00::1", reason: IPReasonReserved},
		{name: "multicast", address: "ff02::1", reason: IPReasonMulticast},
		{name: "documentation", address: "2001:db8::1", reason: IPReasonDocumentation},
		{name: "documentation extended", address: "3fff::1", reason: IPReasonDocumentation},
		{name: "benchmark", address: "2001:2::1", reason: IPReasonBenchmark},
		{name: "IPv4 compatible", address: "::192.0.2.1", reason: IPReasonReserved},
		{name: "NAT64 well known", address: "64:ff9b::808:808", reason: IPReasonReserved},
		{name: "NAT64 local use", address: "64:ff9b:1::1", reason: IPReasonReserved},
		{name: "discard only", address: "100::1", reason: IPReasonReserved},
		{name: "dummy IPv6 prefix", address: "100:0:0:1::1", reason: IPReasonReserved},
		{name: "IETF protocol assignments", address: "2001:100::1", reason: IPReasonReserved},
		{name: "six to four", address: "2002:0808:0808::1", reason: IPReasonReserved},
		{name: "segment routing SIDs", address: "5f00::1", reason: IPReasonReserved},
		{name: "unallocated before global unicast", address: "1fff:ffff::1", reason: IPReasonReserved},
		{name: "unallocated after global unicast", address: "4000::1", reason: IPReasonReserved},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assertBlocked(t, test.address, test.reason)
		})
	}
}

func TestClassifyIPv6ExplicitRangeBoundaries(t *testing.T) {
	tests := []struct {
		name    string
		address string
		reason  IPReason
	}{
		{name: "documentation one first", address: "2001:db8::", reason: IPReasonDocumentation},
		{name: "documentation one last", address: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", reason: IPReasonDocumentation},
		{name: "documentation two first", address: "3fff::", reason: IPReasonDocumentation},
		{name: "documentation two last", address: "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", reason: IPReasonDocumentation},
		{name: "benchmark first", address: "2001:2::", reason: IPReasonBenchmark},
		{name: "benchmark last", address: "2001:2:0:ffff:ffff:ffff:ffff:ffff", reason: IPReasonBenchmark},
		{name: "IPv4 compatible first usable", address: "::2", reason: IPReasonReserved},
		{name: "IPv4 compatible last", address: "::ffff:ffff", reason: IPReasonReserved},
		{name: "NAT64 well known first", address: "64:ff9b::", reason: IPReasonReserved},
		{name: "NAT64 well known last", address: "64:ff9b::ffff:ffff", reason: IPReasonReserved},
		{name: "NAT64 local first", address: "64:ff9b:1::", reason: IPReasonReserved},
		{name: "NAT64 local last", address: "64:ff9b:1:ffff:ffff:ffff:ffff:ffff", reason: IPReasonReserved},
		{name: "discard first", address: "100::", reason: IPReasonReserved},
		{name: "discard last", address: "100::ffff:ffff:ffff:ffff", reason: IPReasonReserved},
		{name: "dummy first", address: "100:0:0:1::", reason: IPReasonReserved},
		{name: "dummy last", address: "100:0:0:1:ffff:ffff:ffff:ffff", reason: IPReasonReserved},
		{name: "IETF assignments first", address: "2001::", reason: IPReasonReserved},
		{name: "IETF assignments last", address: "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", reason: IPReasonReserved},
		{name: "six to four first", address: "2002::", reason: IPReasonReserved},
		{name: "six to four last", address: "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", reason: IPReasonReserved},
		{name: "segment routing first", address: "5f00::", reason: IPReasonReserved},
		{name: "segment routing last", address: "5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff", reason: IPReasonReserved},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assertBlocked(t, test.address, test.reason)
		})
	}
}

func TestClassifyBlockedIPv4MappedIPv6(t *testing.T) {
	tests := []string{
		"::ffff:127.0.0.1",
		"::ffff:7f00:1",
		"::ffff:10.0.0.1",
		"::ffff:100.64.0.0",
		"::ffff:169.254.169.254",
		"::ffff:192.0.2.1",
		"::ffff:198.18.0.0",
		"::ffff:240.0.0.1",
	}

	for _, address := range tests {
		t.Run(address, func(t *testing.T) {
			result := ClassifyIP(address)
			if result.Allowed || result.Reason != IPReasonBlockedIPv4Mapped {
				t.Fatalf("ClassifyIP(%q) = %#v, want blocked mapped IPv4", address, result)
			}
			if !result.Address.Is4() || result.Address.Is4In6() {
				t.Fatalf("ClassifyIP(%q).Address = %v, want unmapped IPv4", address, result.Address)
			}
		})
	}
}

func TestClassifyPublicAddresses(t *testing.T) {
	tests := []struct {
		name       string
		address    string
		normalised string
	}{
		{name: "public IPv4", address: "8.8.8.8", normalised: "8.8.8.8"},
		{name: "public IPv4 before carrier grade NAT", address: "100.63.255.255", normalised: "100.63.255.255"},
		{name: "public IPv4 after carrier grade NAT", address: "100.128.0.0", normalised: "100.128.0.0"},
		{name: "public IPv4 mapped IPv6", address: "::ffff:8.8.8.8", normalised: "8.8.8.8"},
		{name: "global IPv6 lower allocation boundary", address: "2000::", normalised: "2000::"},
		{name: "public IPv6", address: "2606:4700:4700::1111", normalised: "2606:4700:4700::1111"},
		{name: "outside extended documentation", address: "3fff:1000::", normalised: "3fff:1000::"},
		{
			name:       "global IPv6 upper allocation boundary",
			address:    "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
			normalised: "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		},
		{
			name:       "normalises public IPv6",
			address:    "2001:4860:4860:0000:0000:0000:0000:8888",
			normalised: "2001:4860:4860::8888",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := ClassifyIP(test.address)
			if !result.Allowed || result.Reason != IPReasonNone {
				t.Fatalf("ClassifyIP(%q) = %#v, want allowed", test.address, result)
			}
			if result.Normalised != test.normalised || result.Address.String() != test.normalised {
				t.Fatalf("ClassifyIP(%q) = %#v, want normalised %q", test.address, result, test.normalised)
			}
		})
	}
}

func TestClassifyInvalidAddresses(t *testing.T) {
	tests := []string{
		"",
		"example.com",
		" 8.8.8.8",
		"127.1",
		"0177.0.0.1",
		"2130706433",
		"0x7f000001",
		"[::1]",
		"fe80::1%eth0",
	}

	for _, address := range tests {
		t.Run(address, func(t *testing.T) {
			result := ClassifyIP(address)
			if result.Allowed || result.Reason != IPReasonInvalid {
				t.Fatalf("ClassifyIP(%q) = %#v, want invalid", address, result)
			}
			if result.Address.IsValid() || result.Normalised != "" {
				t.Fatalf("ClassifyIP(%q) retained invalid address data: %#v", address, result)
			}
		})
	}
}

func assertBlocked(t *testing.T, address string, reason IPReason) {
	t.Helper()

	result := ClassifyIP(address)
	if result.Allowed || result.Reason != reason {
		t.Fatalf("ClassifyIP(%q) = %#v, want reason %q", address, result, reason)
	}
	want := netip.MustParseAddr(address).Unmap().String()
	if result.Normalised != want || result.Address.String() != want {
		t.Fatalf("ClassifyIP(%q) = %#v, want normalised %q", address, result, want)
	}
}
