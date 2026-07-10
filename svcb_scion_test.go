package dns

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestParseSCIONAddr(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want SCIONAddr
	}{
		{
			name: "decimal ASN, ipv4 host",
			in:   "1-150,10.20.3.215",
			want: SCIONAddr{ISD: 1, ASN: 150, Host: netip.MustParseAddr("10.20.3.215")},
		},
		{
			name: "hex ASN, ipv4 host",
			in:   "71-2:0:4a,10.44.25.3",
			want: SCIONAddr{ISD: 71, ASN: 0x0002_0000_004a, Host: netip.MustParseAddr("10.44.25.3")},
		},
		{
			name: "hex ASN, ipv6 host",
			in:   "1-ff00:0:110,2001:db8::1",
			want: SCIONAddr{ISD: 1, ASN: 0xff00_0000_0110, Host: netip.MustParseAddr("2001:db8::1")},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseSCIONAddr(tc.in)
			if err != nil {
				t.Fatalf("ParseSCIONAddr(%q) unexpected error: %v", tc.in, err)
			}
			if got.ISD != tc.want.ISD || got.ASN != tc.want.ASN || got.Host != tc.want.Host {
				t.Fatalf("ParseSCIONAddr(%q) = %+v, want %+v", tc.in, got, tc.want)
			}
			if s := got.String(); s != tc.in {
				t.Errorf("ParseSCIONAddr(%q).String() = %q, want round-trip %q", tc.in, s, tc.in)
			}
		})
	}
}

func TestParseSCIONAddrErrors(t *testing.T) {
	tests := []struct {
		name string
		in   string
	}{
		{"missing comma", "1-150 10.20.3.215"},
		{"ISD too large", "65536-150,10.20.3.215"},
		{"ASN four hex groups", "1-2:0:0:4a,10.20.3.215"},
		{"empty host", "1-150,"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseSCIONAddr(tc.in); err == nil {
				t.Errorf("ParseSCIONAddr(%q) expected error, got nil", tc.in)
			}
		})
	}
}

func TestSVCBScion(t *testing.T) {
	s := &SVCBScion{
		Addrs: []SCIONAddr{
			{ISD: 1, ASN: 150, Host: netip.MustParseAddr("10.20.3.215")},
			{ISD: 71, ASN: 200, Host: netip.MustParseAddr("2001:db8::1")},
		},
	}

	if s.len() != 24*len(s.Addrs) {
		t.Fatalf("len() = %d, want %d", s.len(), 24*len(s.Addrs))
	}

	b, err := s.pack()
	if err != nil {
		t.Fatalf("pack() unexpected error: %v", err)
	}
	if len(b) != s.len() {
		t.Fatalf("pack() produced %d bytes, want %d", len(b), s.len())
	}

	got := new(SVCBScion)
	if err := got.unpack(b); err != nil {
		t.Fatalf("unpack() unexpected error: %v", err)
	}
	if !reflect.DeepEqual(got, s) {
		t.Fatalf("pack/unpack round trip mismatch: got %+v, want %+v", got, s)
	}

	parsed := new(SVCBScion)
	if err := parsed.parse(`1-150\,10.20.3.215`); err != nil {
		t.Fatalf("parse() unexpected error: %v", err)
	}
	want := []SCIONAddr{{ISD: 1, ASN: 150, Host: netip.MustParseAddr("10.20.3.215")}}
	if !reflect.DeepEqual(parsed.Addrs, want) {
		t.Fatalf("parse() = %+v, want %+v", parsed.Addrs, want)
	}

	if str := parsed.String(); str != `1-150\,10.20.3.215` {
		t.Fatalf("String() = %q, want %q", str, `1-150\,10.20.3.215`)
	}
}

func TestSVCBScionMalformedWire(t *testing.T) {
	s := new(SVCBScion)
	if err := s.unpack(make([]byte, 23)); err == nil {
		t.Fatal("unpack() of 23-byte value expected error, got nil")
	}
	if err := s.unpack(nil); err == nil {
		t.Fatal("unpack() of empty value expected error, got nil")
	}
}

func TestSVCBScionZoneRoundTrip(t *testing.T) {
	s := `x.scion. 300 IN SVCB 1 . alpn=h3 scion=1-150\,10.20.3.215`
	rr, err := NewRR(s)
	if err != nil {
		t.Fatalf("NewRR(%q) unexpected error: %v", s, err)
	}
	svcb, ok := rr.(*SVCB)
	if !ok {
		t.Fatalf("NewRR returned %T, want *SVCB", rr)
	}

	var scion *SVCBScion
	for _, v := range svcb.Value {
		if v.Key() == SVCB_SCION {
			scion, ok = v.(*SVCBScion)
			if !ok {
				t.Fatalf("SVCB_SCION value is %T, want *SVCBScion", v)
			}
		}
	}
	if scion == nil {
		t.Fatal("no SVCB_SCION key/value found in parsed record")
	}
	want := []SCIONAddr{{ISD: 1, ASN: 150, Host: netip.MustParseAddr("10.20.3.215")}}
	if !reflect.DeepEqual(scion.Addrs, want) {
		t.Fatalf("scion.Addrs = %+v, want %+v", scion.Addrs, want)
	}

	rr2, err := NewRR(rr.String())
	if err != nil {
		t.Fatalf("NewRR(rr.String()) unexpected error: %v; original String() = %q", err, rr.String())
	}
	if !reflect.DeepEqual(rr, rr2) {
		t.Fatalf("round trip mismatch:\n  original: %+v (%s)\n  reparsed: %+v (%s)", rr, rr.String(), rr2, rr2.String())
	}
}
