package edns

import (
	"net/netip"
	"testing"

	"github.com/miekg/dns"
)

func TestApplyCreatesOPTWithConfiguredPayloadAndDO(t *testing.T) {
	policy, err := NewPolicy(true, 1232, true)
	if err != nil {
		t.Fatalf("NewPolicy() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)

	if err := policy.Apply(request, netip.MustParseAddr("192.0.2.10")); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	opt := request.IsEdns0()
	if opt == nil {
		t.Fatal("OPT record was not created")
	}
	if got := opt.UDPSize(); got != 1232 {
		t.Fatalf("UDPSize() = %d, want 1232", got)
	}
	if opt.Hdr.Ttl&dnssecOKFlag == 0 {
		t.Fatal("DO bit was not set")
	}
}

func TestApplyPreservesExistingOptionsAndClearsDO(t *testing.T) {
	policy, err := NewPolicy(true, 1400, false)
	if err != nil {
		t.Fatalf("NewPolicy() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.SetUDPSize(512)
	opt.Hdr.Ttl |= dnssecOKFlag
	cookie := &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"}
	opt.Option = []dns.EDNS0{cookie}
	request.Extra = append(request.Extra, opt)

	if err := policy.Apply(request, netip.Addr{}); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	got := request.IsEdns0()
	if got == nil {
		t.Fatal("OPT record disappeared")
	}
	if got.UDPSize() != 1400 {
		t.Fatalf("UDPSize() = %d, want 1400", got.UDPSize())
	}
	if got.Hdr.Ttl&dnssecOKFlag != 0 {
		t.Fatal("DO bit remained set")
	}
	if len(got.Option) != 1 {
		t.Fatalf("EDNS option count = %d, want 1", len(got.Option))
	}
	if _, ok := got.Option[0].(*dns.EDNS0_COOKIE); !ok {
		t.Fatalf("preserved option type = %T, want EDNS0_COOKIE", got.Option[0])
	}
}

func TestApplyMergesMultipleOPTRecords(t *testing.T) {
	policy, err := NewPolicy(true, 1232, false)
	if err != nil {
		t.Fatalf("NewPolicy() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	first := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	first.Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"}}
	second := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	second.Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "1112131415161718"}}
	request.Extra = append(request.Extra, first, second)

	if err := policy.Apply(request, netip.Addr{}); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	count := 0
	for _, record := range request.Extra {
		if _, ok := record.(*dns.OPT); ok {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("OPT record count = %d, want 1", count)
	}
	if len(request.IsEdns0().Option) != 2 {
		t.Fatalf("merged option count = %d, want 2", len(request.IsEdns0().Option))
	}
}

func TestDisabledPolicyLeavesRequestUnchanged(t *testing.T) {
	policy, err := NewPolicy(false, 1232, true)
	if err != nil {
		t.Fatalf("NewPolicy() error = %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	if err := policy.Apply(request, netip.Addr{}); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if request.IsEdns0() != nil {
		t.Fatal("disabled EDNS policy unexpectedly modified request")
	}
}

func TestNewPolicyRejectsInvalidPayloadSize(t *testing.T) {
	for _, size := range []uint16{0, 511, 4097} {
		if _, err := NewPolicy(true, size, false); err == nil {
			t.Errorf("NewPolicy(%d) error = nil, want validation error", size)
		}
	}
}
