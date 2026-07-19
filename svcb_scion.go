package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// SCIONAddr is a SCION ISD-ASN,host address as used by the "scion"
// SvcParamKey (SVCB_SCION). See draft-john-scion-svcb-02.
//
// The ASN may be written in the presentation format either as a plain
// decimal number or as exactly three colon-separated groups of 1-4 hex
// digits (e.g. "2:0:4a"); the parsed form is preserved so String can
// round-trip it.
type SCIONAddr struct {
	ISD  uint16
	ASN  uint64 // 48-bit AS number
	Host netip.Addr

	hexASN bool // whether ASN was parsed/should be printed in hex-group form
}

// ParseSCIONAddr parses a SCION address in "ISD-ASN,host" presentation
// format, e.g. "1-150,10.20.3.215" or "1-ff00:0:110,2001:db8::1".
func ParseSCIONAddr(s string) (SCIONAddr, error) {
	isdPart, rest, ok := strings.Cut(s, "-")
	if !ok {
		return SCIONAddr{}, errors.New("bad scion address: missing '-' between ISD and AS")
	}
	isd, err := strconv.ParseUint(isdPart, 10, 16)
	if err != nil {
		return SCIONAddr{}, fmt.Errorf("bad scion address: bad ISD: %w", err)
	}

	asnPart, hostPart, ok := strings.Cut(rest, ",")
	if !ok {
		return SCIONAddr{}, errors.New("bad scion address: missing ',' between AS and host")
	}
	if hostPart == "" {
		return SCIONAddr{}, errors.New("bad scion address: empty host")
	}

	asn, hexASN, err := parseSCIONASN(asnPart)
	if err != nil {
		return SCIONAddr{}, err
	}

	host, err := netip.ParseAddr(hostPart)
	if err != nil {
		return SCIONAddr{}, fmt.Errorf("bad scion address: bad host: %w", err)
	}

	return SCIONAddr{ISD: uint16(isd), ASN: asn, Host: host, hexASN: hexASN}, nil
}

// parseSCIONASN parses a 48-bit AS number, either as a plain decimal
// number or as exactly three colon-separated groups of 1-4 hex digits.
func parseSCIONASN(s string) (asn uint64, hexASN bool, err error) {
	if strings.Contains(s, ":") {
		groups := strings.Split(s, ":")
		if len(groups) != 3 {
			return 0, false, fmt.Errorf("bad scion address: hex AS must have exactly 3 groups, got %d", len(groups))
		}
		for _, g := range groups {
			if len(g) == 0 || len(g) > 4 {
				return 0, false, fmt.Errorf("bad scion address: bad AS hex group %q", g)
			}
			v, err := strconv.ParseUint(g, 16, 16)
			if err != nil {
				return 0, false, fmt.Errorf("bad scion address: bad AS hex group %q: %w", g, err)
			}
			asn = asn<<16 | v
		}
		return asn, true, nil
	}

	asn, err = strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false, fmt.Errorf("bad scion address: bad AS: %w", err)
	}
	if asn >= 1<<48 {
		return 0, false, errors.New("bad scion address: AS out of range (must fit in 48 bits)")
	}
	return asn, false, nil
}

// String returns the presentation format of a, e.g. "1-150,10.20.3.215".
// The AS number is printed in the same form (decimal or hex-groups) that
// it was parsed in.
func (a SCIONAddr) String() string {
	var asnStr string
	if a.hexASN {
		asnStr = fmt.Sprintf("%x:%x:%x", (a.ASN>>32)&0xffff, (a.ASN>>16)&0xffff, a.ASN&0xffff)
	} else {
		asnStr = strconv.FormatUint(a.ASN, 10)
	}
	return strconv.FormatUint(uint64(a.ISD), 10) + "-" + asnStr + "," + a.Host.String()
}

// SVCBScion pair is used to convey SCION ISD-ASN,host addresses that may
// be used to reach the SVCB/HTTPS record's Target over SCION.
// See draft-john-scion-svcb-02 (Private Use until IANA assignment).
//
// Basic use pattern for creating a scion option:
//
//	h := new(dns.HTTPS)
//	h.Hdr = dns.RR_Header{Name: ".", Rrtype: dns.TypeHTTPS, Class: dns.ClassINET}
//	e := new(dns.SVCBScion)
//	a, _ := dns.ParseSCIONAddr("1-150,10.20.3.215")
//	e.Addrs = []dns.SCIONAddr{a}
//	h.Value = append(h.Value, e)
type SVCBScion struct {
	Addrs []SCIONAddr
}

func (*SVCBScion) Key() SVCBKey { return SVCB_SCION }
func (s *SVCBScion) len() int   { return 24 * len(s.Addrs) }

// pack encodes each address as [ISD:2][ASN:6][host:16], where host is the
// 16-byte form of the address (IPv4 addresses are packed as IPv4-mapped
// IPv6 addresses).
func (s *SVCBScion) pack() ([]byte, error) {
	b := make([]byte, 0, 24*len(s.Addrs))
	for _, a := range s.Addrs {
		if a.ASN >= 1<<48 {
			return nil, errors.New("bad svcbscion: AS out of range (must fit in 48 bits)")
		}
		if !a.Host.IsValid() {
			return nil, errors.New("bad svcbscion: invalid host")
		}

		var isdBuf [2]byte
		binary.BigEndian.PutUint16(isdBuf[:], a.ISD)
		b = append(b, isdBuf[:]...)

		var asnBuf [8]byte
		binary.BigEndian.PutUint64(asnBuf[:], a.ASN)
		b = append(b, asnBuf[2:]...)

		host := a.Host.As16()
		b = append(b, host[:]...)
	}
	return b, nil
}

func (s *SVCBScion) unpack(b []byte) error {
	if len(b) == 0 || len(b)%24 != 0 {
		return errors.New("bad svcbscion: byte array length is not a positive multiple of 24")
	}
	addrs := make([]SCIONAddr, 0, len(b)/24)
	for i := 0; i < len(b); i += 24 {
		isd := binary.BigEndian.Uint16(b[i : i+2])

		var asnBuf [8]byte
		copy(asnBuf[2:], b[i+2:i+8])
		asn := binary.BigEndian.Uint64(asnBuf[:])

		var hostBuf [16]byte
		copy(hostBuf[:], b[i+8:i+24])
		host := netip.AddrFrom16(hostBuf).Unmap()

		// Wire values carry no parsed text form to preserve, so rendering
		// follows the canonical SCION convention (scionproto addr.AS.String()):
		// ASNs >= 2^32 print as three hex groups, smaller ones in decimal.
		addrs = append(addrs, SCIONAddr{ISD: isd, ASN: asn, Host: host, hexASN: asn >= 1<<32})
	}
	s.Addrs = addrs
	return nil
}

// String returns the zone-file presentation format of s: a comma-separated
// list of SCIONAddr.
//
// RFC 9460 decodes a presentation value in two stages -- character-string
// decoding (Appendix A) and then value-list decoding (Appendix A.1) -- so the
// "\," that the value-list stage must see has to survive the first stage. The
// comma inside each SCION address (between AS and host) is therefore written
// "\\," in a zone file, exactly as "alpn" doubly-escapes its embedded commas.
// A single "\," would decode to a bare comma at the first stage and split the
// address into fragments. See draft-john-scion-svcb-02, Presentation Format.
func (s *SVCBScion) String() string {
	var str strings.Builder
	for i, a := range s.Addrs {
		if i > 0 {
			str.WriteByte(',')
		}
		astr := a.String()
		str.Grow(len(astr) + 2)
		for j := 0; j < len(astr); j++ {
			switch e := astr[j]; e {
			// Doubly-escaped: zone "\\," -> char-string "\," -> item ",".
			case ',':
				str.WriteString(`\\,`)
			// Zone "\\\\" -> char-string "\\" -> item "\".
			case '\\':
				str.WriteString(`\\\\`)
			default:
				str.WriteByte(e)
			}
		}
	}
	return str.String()
}

// parse decodes b, the zone-file presentation value, into SCIONAddr items,
// applying the two decoding stages of RFC 9460 in order: nextByte performs
// character-string decoding (Appendix A, so \DDD and \X are honored), and the
// result is then value-list decoded (Appendix A.1). A character-string-decoded
// comma separates items; a character-string-decoded backslash introduces a
// value-list escape whose next decoded byte ("," or "\") is taken literally as
// address text, which is what lets ParseSCIONAddr see its own ISD-AS,host
// separator.
//
// Consequently the inner comma must be written "\\," in a zone file. A single
// "\," decodes to a bare comma in the first stage and therefore splits the
// address into fragments that are not SCION addresses; such a record is
// malformed and is rejected here so the caller ignores it entirely, per
// draft-john-scion-svcb-02.
func (s *SVCBScion) parse(b string) error {
	if len(b) == 0 {
		return errors.New("bad svcbscion: empty scion value")
	}

	var addrs []SCIONAddr
	var item []byte
	for p := 0; p < len(b); {
		c, q := nextByte(b, p)
		if q == 0 {
			return errors.New("bad svcbscion: unterminated escape")
		}
		p += q
		if c == ',' {
			if len(item) == 0 {
				return errors.New("bad svcbscion: empty scion address")
			}
			addr, err := ParseSCIONAddr(string(item))
			if err != nil {
				return fmt.Errorf("bad svcbscion: %w", err)
			}
			addrs = append(addrs, addr)
			item = nil
			continue
		}
		if c == '\\' {
			dc, dq := nextByte(b, p)
			if dq == 0 {
				return errors.New("bad svcbscion: unterminated escape decoding comma-separated list")
			}
			if dc != '\\' && dc != ',' {
				return errors.New("bad svcbscion: bad escaped character decoding comma-separated list")
			}
			p += dq
			c = dc
		}
		item = append(item, c)
	}
	if len(item) == 0 {
		return errors.New("bad svcbscion: last scion address empty")
	}
	addr, err := ParseSCIONAddr(string(item))
	if err != nil {
		return fmt.Errorf("bad svcbscion: %w", err)
	}
	s.Addrs = append(addrs, addr)
	return nil
}

func (s *SVCBScion) copy() SVCBKeyValue {
	return &SVCBScion{Addrs: cloneSlice(s.Addrs)}
}
