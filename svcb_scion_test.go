package dns

import (
	"bytes"
	"encoding/hex"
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
	if err := parsed.parse(`1-150\\,10.20.3.215`); err != nil {
		t.Fatalf("parse() unexpected error: %v", err)
	}
	want := []SCIONAddr{{ISD: 1, ASN: 150, Host: netip.MustParseAddr("10.20.3.215")}}
	if !reflect.DeepEqual(parsed.Addrs, want) {
		t.Fatalf("parse() = %+v, want %+v", parsed.Addrs, want)
	}

	if str := parsed.String(); str != `1-150\\,10.20.3.215` {
		t.Fatalf("String() = %q, want %q", str, `1-150\\,10.20.3.215`)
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
	s := `x.scion. 300 IN SVCB 1 . alpn=h3 scion=1-150\\,10.20.3.215`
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

// Wire vectors: presentation form <-> exact 24-octet encoding. These cases
// are duplicated verbatim in draft-john-scion-svcb's Test Vectors appendix;
// keep the two in sync.
func TestSCIONWireVectors(t *testing.T) {
	vectors := []struct {
		name         string
		presentation string
		wireHex      string // ISD(2) | ASN(6) | host(16)
	}{
		{"decimal ASN, v4-mapped host", "1-150,10.20.3.215",
			"0001" + "000000000096" + "00000000000000000000ffff0a1403d7"},
		{"hex ASN, v6 host", "1-ff00:0:110,2001:db8::1",
			"0001" + "ff0000000110" + "20010db8000000000000000000000001"},
		{"live testbed vector (games.scion)", "71-2:0:4a,10.44.25.3",
			"0047" + "00020000004a" + "00000000000000000000ffff0a2c1903"},
	}
	for _, tc := range vectors {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := hex.DecodeString(tc.wireHex)
			if err != nil {
				t.Fatal(err)
			}
			a, err := ParseSCIONAddr(tc.presentation)
			if err != nil {
				t.Fatalf("ParseSCIONAddr(%q): %v", tc.presentation, err)
			}
			packed, err := (&SVCBScion{Addrs: []SCIONAddr{a}}).pack()
			if err != nil {
				t.Fatalf("pack(): %v", err)
			}
			if !bytes.Equal(packed, wire) {
				t.Fatalf("pack(%q) = %x, want %x", tc.presentation, packed, wire)
			}
			// Wire -> presentation: no parsed text form exists, so rendering
			// must follow the canonical SCION convention (hex groups >= 2^32).
			got := new(SVCBScion)
			if err := got.unpack(wire); err != nil {
				t.Fatalf("unpack(%x): %v", wire, err)
			}
			if len(got.Addrs) != 1 {
				t.Fatalf("unpack(%x) yielded %d addrs, want 1", wire, len(got.Addrs))
			}
			if s := got.Addrs[0].String(); s != tc.presentation {
				t.Errorf("unpack(%x).String() = %q, want %q", wire, s, tc.presentation)
			}
		})
	}
}

// The rendering threshold sits exactly at 2^32 (scionproto addr.AS.String()).
func TestSCIONASNRenderThreshold(t *testing.T) {
	const host = "00000000000000000000ffff0a000001" // ::ffff:10.0.0.1
	cases := []struct {
		name    string
		wireHex string
		want    string
	}{
		{"max decimal ASN (2^32-1)", "0001" + "0000ffffffff" + host, "1-4294967295,10.0.0.1"},
		{"min hex ASN (2^32)", "0001" + "000100000000" + host, "1-1:0:0,10.0.0.1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := hex.DecodeString(tc.wireHex)
			if err != nil {
				t.Fatal(err)
			}
			s := new(SVCBScion)
			if err := s.unpack(wire); err != nil {
				t.Fatalf("unpack(%x): %v", wire, err)
			}
			if got := s.Addrs[0].String(); got != tc.want {
				t.Errorf("unpack(%x).String() = %q, want %q", wire, got, tc.want)
			}
		})
	}
}

// Multi-address value: escaped-comma list form, pack/unpack/parse/String all
// agree. DeepEqual works because these vectors use the canonical text forms,
// so parse-derived and threshold-derived hexASN coincide.
func TestSVCBScionMultiAddr(t *testing.T) {
	const pres = `1-150\\,10.20.3.215,1-ff00:0:110\\,2001:db8::1`
	wire, err := hex.DecodeString(
		"0001" + "000000000096" + "00000000000000000000ffff0a1403d7" +
			"0001" + "ff0000000110" + "20010db8000000000000000000000001")
	if err != nil {
		t.Fatal(err)
	}

	s := new(SVCBScion)
	if err := s.parse(pres); err != nil {
		t.Fatalf("parse(%q): %v", pres, err)
	}
	if len(s.Addrs) != 2 {
		t.Fatalf("parse(%q) yielded %d addrs, want 2", pres, len(s.Addrs))
	}
	packed, err := s.pack()
	if err != nil {
		t.Fatalf("pack(): %v", err)
	}
	if !bytes.Equal(packed, wire) {
		t.Fatalf("pack() = %x, want %x", packed, wire)
	}
	if got := s.String(); got != pres {
		t.Fatalf("String() = %q, want %q", got, pres)
	}

	u := new(SVCBScion)
	if err := u.unpack(wire); err != nil {
		t.Fatalf("unpack(%x): %v", wire, err)
	}
	if !reflect.DeepEqual(u, s) {
		t.Fatalf("unpack mismatch: got %+v, want %+v", u, s)
	}
	if got := u.String(); got != pres {
		t.Fatalf("unpacked String() = %q, want %q", got, pres)
	}
}

// The draft's only wire-validity gate is the 24-octet multiple; unspecified
// hosts are NOT prohibited. Pin acceptance so a future rejection would be a
// deliberate, draft-visible change.
func TestSCIONAddrUnspecifiedHostAccepted(t *testing.T) {
	for _, in := range []string{"1-150,::", "1-150,0.0.0.0"} {
		t.Run(in, func(t *testing.T) {
			a, err := ParseSCIONAddr(in)
			if err != nil {
				t.Fatalf("ParseSCIONAddr(%q): %v", in, err)
			}
			packed, err := (&SVCBScion{Addrs: []SCIONAddr{a}}).pack()
			if err != nil {
				t.Fatalf("pack(): %v", err)
			}
			if len(packed) != 24 {
				t.Fatalf("pack() = %d bytes, want 24", len(packed))
			}
			u := new(SVCBScion)
			if err := u.unpack(packed); err != nil {
				t.Fatalf("unpack(): %v", err)
			}
			if got := u.Addrs[0].String(); got != in {
				t.Errorf("round-trip = %q, want %q", got, in)
			}
		})
	}
}

// TestSVCBScionPresentationVectorsDraft02 encodes the "Presentation Decoding
// Vectors" of draft-john-scion-svcb-02 verbatim. RFC 9460 decodes a
// presentation value in two stages: character-string decoding (Appendix A)
// then value-list decoding (Appendix A.1). The "\," that the value-list stage
// must see is therefore written "\\," in a zone file; a single "\," decodes to
// a bare comma at the first stage and splits the address into fragments, which
// makes the record malformed.
func TestSVCBScionPresentationVectorsDraft02(t *testing.T) {
	v4 := SCIONAddr{ISD: 1, ASN: 150, Host: netip.MustParseAddr("10.20.3.215")}
	v6 := SCIONAddr{ISD: 1, ASN: 0xff0000000110, Host: netip.MustParseAddr("2001:db8::1"), hexASN: true}

	t.Run("single address", func(t *testing.T) {
		s := new(SVCBScion)
		if err := s.parse(`1-150\\,10.20.3.215`); err != nil {
			t.Fatalf("parse: %v", err)
		}
		if want := []SCIONAddr{v4}; !reflect.DeepEqual(s.Addrs, want) {
			t.Fatalf("parse = %+v, want %+v", s.Addrs, want)
		}
		if got, want := s.String(), `1-150\\,10.20.3.215`; got != want {
			t.Fatalf("String() = %q, want %q", got, want)
		}
	})

	t.Run("two addresses", func(t *testing.T) {
		s := new(SVCBScion)
		if err := s.parse(`1-150\\,10.20.3.215,1-ff00:0:110\\,2001:db8::1`); err != nil {
			t.Fatalf("parse: %v", err)
		}
		if want := []SCIONAddr{v4, v6}; !reflect.DeepEqual(s.Addrs, want) {
			t.Fatalf("parse = %+v, want %+v", s.Addrs, want)
		}
		if got, want := s.String(), `1-150\\,10.20.3.215,1-ff00:0:110\\,2001:db8::1`; got != want {
			t.Fatalf("String() = %q, want %q", got, want)
		}
	})

	// Third vector: a single "\," does not survive character-string decoding,
	// so the comma splits the value into [1-150] and [10.20.3.215], neither of
	// which is a SCION address. The record MUST be entirely ignored.
	t.Run("single backslash is malformed", func(t *testing.T) {
		s := new(SVCBScion)
		if err := s.parse(`1-150\,10.20.3.215`); err == nil {
			t.Fatalf("parse(`1-150\\\\,10.20.3.215`) = %+v, want error (malformed per draft-02)", s.Addrs)
		}
	})

	t.Run("zone round trip", func(t *testing.T) {
		in := `x.scion. 300 IN SVCB 1 . alpn=h3 scion=1-150\\,10.20.3.215`
		rr, err := NewRR(in)
		if err != nil {
			t.Fatalf("NewRR(%q): %v", in, err)
		}
		rr2, err := NewRR(rr.String())
		if err != nil {
			t.Fatalf("NewRR(rr.String()=%q): %v", rr.String(), err)
		}
		if !reflect.DeepEqual(rr, rr2) {
			t.Fatalf("round trip mismatch:\n  %s\n  %s", rr.String(), rr2.String())
		}
	})
}
