package dns

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"testing"
)

// Wire vectors: presentation form <-> exact item-octet encoding. These are
// duplicated verbatim in draft-john-scion-svcb's Test Vectors appendix;
// keep the two in sync.
func TestSCIONPolicyWireVectors(t *testing.T) {
	vectors := []struct {
		name         string
		presentation string
		wireHex      string // concatenated type|length|value items
	}{
		{"preference only", "bw,latency", "0100" + "0000"},
		{"preference plus thresholds", "latency,maxlat=50ms,minbw=25M",
			"0000" + "4004" + "0000c350" + "4104" + "000061a8"},
	}
	for _, tc := range vectors {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := hex.DecodeString(tc.wireHex)
			if err != nil {
				t.Fatal(err)
			}
			s := new(SVCBScionPolicy)
			if err := s.parse(tc.presentation); err != nil {
				t.Fatalf("parse(%q): %v", tc.presentation, err)
			}
			packed, err := s.pack()
			if err != nil {
				t.Fatalf("pack(): %v", err)
			}
			if !bytes.Equal(packed, wire) {
				t.Fatalf("pack(%q) = %x, want %x", tc.presentation, packed, wire)
			}
			u := new(SVCBScionPolicy)
			if err := u.unpack(wire); err != nil {
				t.Fatalf("unpack(%x): %v", wire, err)
			}
			if got := u.String(); got != tc.presentation {
				t.Errorf("unpack(%x).String() = %q, want %q", wire, got, tc.presentation)
			}
			if s.len() != len(wire) {
				t.Errorf("len() = %d, want %d", s.len(), len(wire))
			}
		})
	}
}

func TestSCIONPolicyParseErrors(t *testing.T) {
	cases := []struct{ name, in string }{
		{"empty value", ""},
		{"empty item", "latency,,bw"},
		{"unknown metric", "speed"},
		{"maxlat missing suffix", "latency,maxlat=50"},
		{"minbw lowercase suffix", "minbw=25m"},
		{"maxlat overflow", "maxlat=4294967295s"},
		{"unknown threshold key", "maxjitter=5ms"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := new(SVCBScionPolicy).parse(tc.in); err == nil {
				t.Errorf("parse(%q) expected error, got nil", tc.in)
			}
		})
	}
}

func TestSCIONPolicyMalformedWire(t *testing.T) {
	cases := []struct{ name, wireHex string }{
		{"empty value", ""},
		{"truncated header", "00"},
		{"prefer with non-zero length", "0001ff"},
		{"max-latency wrong length", "40030000c3"},
		{"length overruns value", "40040000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := hex.DecodeString(tc.wireHex)
			if err != nil {
				t.Fatal(err)
			}
			if err := new(SVCBScionPolicy).unpack(wire); err == nil {
				t.Errorf("unpack(%x) expected error, got nil", wire)
			}
		})
	}
}

// Unknown item types are skipped via their length and DROPPED (the draft
// only requires receivers to skip them); re-pack after unpack may therefore
// shrink. A value of ONLY unknown items unpacks to zero items without error
// (present-but-inscrutable is not malformed), and pack() then refuses.
func TestSCIONPolicyUnknownItemsSkipped(t *testing.T) {
	wire, err := hex.DecodeString("7f02beef" + "0000") // unknown(2) + prefer-latency
	if err != nil {
		t.Fatal(err)
	}
	s := new(SVCBScionPolicy)
	if err := s.unpack(wire); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if len(s.Items) != 1 || s.Items[0].Prefer == nil || *s.Items[0].Prefer != PolicyMetricLatency {
		t.Fatalf("items = %+v, want single prefer-latency", s.Items)
	}
	if got := s.String(); got != "latency" {
		t.Fatalf("String() = %q, want %q", got, "latency")
	}

	allUnknown, _ := hex.DecodeString("7f02beef")
	u := new(SVCBScionPolicy)
	if err := u.unpack(allUnknown); err != nil {
		t.Fatalf("unpack(all-unknown): %v", err)
	}
	if len(u.Items) != 0 {
		t.Fatalf("all-unknown items = %+v, want none", u.Items)
	}
	if _, err := u.pack(); err == nil {
		t.Fatal("pack() of zero items expected error, got nil")
	}
}

// Duplicates survive the codec faithfully (first-wins is consumer-side
// draft semantics, not wire normalization).
func TestSCIONPolicyDuplicatesFaithful(t *testing.T) {
	s := new(SVCBScionPolicy)
	if err := s.parse("latency,latency"); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(s.Items) != 2 {
		t.Fatalf("items = %d, want 2", len(s.Items))
	}
	if got := s.String(); got != "latency,latency" {
		t.Fatalf("String() = %q", got)
	}
}

// Largest-exact-unit rendering: value-exact, not token-identical.
func TestSCIONPolicyUnitRendering(t *testing.T) {
	cases := []struct{ in, out string }{
		{"maxlat=50000us", "maxlat=50ms"},
		{"maxlat=1500us", "maxlat=1500us"},
		{"maxlat=2000ms", "maxlat=2s"},
		{"minbw=25000K", "minbw=25M"},
		{"minbw=1500K", "minbw=1500K"},
		{"minbw=2000M", "minbw=2G"},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			s := new(SVCBScionPolicy)
			if err := s.parse(tc.in); err != nil {
				t.Fatalf("parse: %v", err)
			}
			b, err := s.pack()
			if err != nil {
				t.Fatalf("pack: %v", err)
			}
			u := new(SVCBScionPolicy)
			if err := u.unpack(b); err != nil {
				t.Fatalf("unpack: %v", err)
			}
			if got := u.String(); got != tc.out {
				t.Errorf("round-trip(%q) = %q, want %q", tc.in, got, tc.out)
			}
		})
	}
}

func TestSCIONPolicyZoneRoundTrip(t *testing.T) {
	in := `x.scion. 300 IN SVCB 1 . alpn=h3 scion=71-2:0:4a\\,10.44.25.3 scion-policy=latency,maxlat=50ms`
	rr, err := NewRR(in)
	if err != nil {
		t.Fatalf("NewRR(%q): %v", in, err)
	}
	svcb, ok := rr.(*SVCB)
	if !ok {
		t.Fatalf("NewRR returned %T, want *SVCB", rr)
	}
	var pol *SVCBScionPolicy
	for _, v := range svcb.Value {
		if v.Key() == SVCB_SCION_POLICY {
			pol = v.(*SVCBScionPolicy)
		}
	}
	if pol == nil {
		t.Fatal("no SVCB_SCION_POLICY value found")
	}
	if len(pol.Items) != 2 || pol.Items[0].Prefer == nil || pol.Items[1].MaxLatencyUs == nil || *pol.Items[1].MaxLatencyUs != 50000 {
		t.Fatalf("items = %+v", pol.Items)
	}
	rr2, err := NewRR(rr.String())
	if err != nil {
		t.Fatalf("NewRR(rr.String()): %v (String was %q)", err, rr.String())
	}
	if !reflect.DeepEqual(rr, rr2) {
		t.Fatalf("round trip mismatch:\n  original: %s\n  reparsed: %s", rr.String(), rr2.String())
	}
}
