package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// PolicyMetric is a path metric a service can express a preference over in
// the "scion-policy" SvcParamKey. Values double as the wire item type.
type PolicyMetric uint8

const (
	PolicyMetricLatency   PolicyMetric = 0
	PolicyMetricBandwidth PolicyMetric = 1
	PolicyMetricHops      PolicyMetric = 2
)

// Threshold wire item types. Units follow SCION path-metadata conventions
// (latency in microseconds, bandwidth in Kbit/s).
const (
	scionPolicyMaxLatency   = 0x40 // uint32 microseconds
	scionPolicyMinBandwidth = 0x41 // uint32 Kbit/s
)

var scionPolicyMetricToken = map[PolicyMetric]string{
	PolicyMetricLatency:   "latency",
	PolicyMetricBandwidth: "bw",
	PolicyMetricHops:      "hops",
}

// ScionPolicyItem is exactly one policy item: a metric preference
// (Prefer != nil) or a threshold (exactly one of MaxLatencyUs /
// MinBandwidthKbps != nil).
type ScionPolicyItem struct {
	Prefer           *PolicyMetric
	MaxLatencyUs     *uint32
	MinBandwidthKbps *uint32
}

// SVCBScionPolicy (draft-john-scion-svcb, key 65281) advertises how clients
// should select SCION paths to the service: ordered metric preferences plus
// optional threshold constraints. Advisory only. Items preserve wire /
// presentation order. Unknown wire item types are skipped via their length
// and dropped (the draft requires receivers to skip them), so pack after
// unpack can shrink the value; a value of only unknown items unpacks to
// zero items without error, and pack() of zero items refuses.
type SVCBScionPolicy struct {
	Items []ScionPolicyItem
}

func (*SVCBScionPolicy) Key() SVCBKey { return SVCB_SCION_POLICY }

func (s *SVCBScionPolicy) len() int {
	l := 0
	for _, it := range s.Items {
		if it.Prefer != nil {
			l += 2
		} else {
			l += 6
		}
	}
	return l
}

func (s *SVCBScionPolicy) pack() ([]byte, error) {
	if len(s.Items) == 0 {
		return nil, errors.New("bad svcbscionpolicy: no items")
	}
	b := make([]byte, 0, s.len())
	for _, it := range s.Items {
		switch {
		case it.Prefer != nil:
			if _, ok := scionPolicyMetricToken[*it.Prefer]; !ok {
				return nil, errors.New("bad svcbscionpolicy: unknown preference metric")
			}
			b = append(b, byte(*it.Prefer), 0)
		case it.MaxLatencyUs != nil:
			b = append(b, scionPolicyMaxLatency, 4)
			b = binary.BigEndian.AppendUint32(b, *it.MaxLatencyUs)
		case it.MinBandwidthKbps != nil:
			b = append(b, scionPolicyMinBandwidth, 4)
			b = binary.BigEndian.AppendUint32(b, *it.MinBandwidthKbps)
		default:
			return nil, errors.New("bad svcbscionpolicy: empty policy item")
		}
	}
	return b, nil
}

func (s *SVCBScionPolicy) unpack(b []byte) error {
	if len(b) == 0 {
		return errors.New("bad svcbscionpolicy: empty value")
	}
	var items []ScionPolicyItem
	for i := 0; i < len(b); {
		if i+2 > len(b) {
			return errors.New("bad svcbscionpolicy: truncated item header")
		}
		typ, ln := b[i], int(b[i+1])
		i += 2
		if i+ln > len(b) {
			return errors.New("bad svcbscionpolicy: item length overruns value")
		}
		v := b[i : i+ln]
		i += ln
		switch typ {
		case byte(PolicyMetricLatency), byte(PolicyMetricBandwidth), byte(PolicyMetricHops):
			if ln != 0 {
				return errors.New("bad svcbscionpolicy: preference item with non-zero length")
			}
			m := PolicyMetric(typ)
			items = append(items, ScionPolicyItem{Prefer: &m})
		case scionPolicyMaxLatency:
			if ln != 4 {
				return errors.New("bad svcbscionpolicy: max-latency length must be 4")
			}
			u := binary.BigEndian.Uint32(v)
			items = append(items, ScionPolicyItem{MaxLatencyUs: &u})
		case scionPolicyMinBandwidth:
			if ln != 4 {
				return errors.New("bad svcbscionpolicy: min-bandwidth length must be 4")
			}
			u := binary.BigEndian.Uint32(v)
			items = append(items, ScionPolicyItem{MinBandwidthKbps: &u})
		default:
			// Unknown item type: skip via length (forward compatibility).
		}
	}
	s.Items = items
	return nil
}

// String renders items in wire order; threshold values use the largest
// exact unit, so round-tripping is value-exact, not token-identical.
func (s *SVCBScionPolicy) String() string {
	parts := make([]string, 0, len(s.Items))
	for _, it := range s.Items {
		switch {
		case it.Prefer != nil:
			if tok, ok := scionPolicyMetricToken[*it.Prefer]; ok {
				parts = append(parts, tok)
			}
		case it.MaxLatencyUs != nil:
			parts = append(parts, "maxlat="+formatScionLatency(*it.MaxLatencyUs))
		case it.MinBandwidthKbps != nil:
			parts = append(parts, "minbw="+formatScionBandwidth(*it.MinBandwidthKbps))
		}
	}
	return strings.Join(parts, ",")
}

func formatScionLatency(us uint32) string {
	switch {
	case us%1_000_000 == 0:
		return strconv.FormatUint(uint64(us/1_000_000), 10) + "s"
	case us%1_000 == 0:
		return strconv.FormatUint(uint64(us/1_000), 10) + "ms"
	default:
		return strconv.FormatUint(uint64(us), 10) + "us"
	}
}

func formatScionBandwidth(kbps uint32) string {
	switch {
	case kbps%1_000_000 == 0:
		return strconv.FormatUint(uint64(kbps/1_000_000), 10) + "G"
	case kbps%1_000 == 0:
		return strconv.FormatUint(uint64(kbps/1_000), 10) + "M"
	default:
		return strconv.FormatUint(uint64(kbps), 10) + "K"
	}
}

func (s *SVCBScionPolicy) parse(b string) error {
	if len(b) == 0 {
		return errors.New("bad svcbscionpolicy: empty policy value")
	}
	var items []ScionPolicyItem
	for _, tok := range strings.Split(b, ",") {
		if tok == "" {
			return errors.New("bad svcbscionpolicy: empty policy item")
		}
		key, val, isKV := strings.Cut(tok, "=")
		if !isKV {
			var m PolicyMetric
			switch tok {
			case "latency":
				m = PolicyMetricLatency
			case "bw":
				m = PolicyMetricBandwidth
			case "hops":
				m = PolicyMetricHops
			default:
				return fmt.Errorf("bad svcbscionpolicy: unknown metric %q", tok)
			}
			mm := m
			items = append(items, ScionPolicyItem{Prefer: &mm})
			continue
		}
		switch key {
		case "maxlat":
			us, err := parseScionLatency(val)
			if err != nil {
				return err
			}
			items = append(items, ScionPolicyItem{MaxLatencyUs: &us})
		case "minbw":
			kbps, err := parseScionBandwidth(val)
			if err != nil {
				return err
			}
			items = append(items, ScionPolicyItem{MinBandwidthKbps: &kbps})
		default:
			return fmt.Errorf("bad svcbscionpolicy: unknown threshold %q", key)
		}
	}
	s.Items = items
	return nil
}

// parseScionLatency parses "<int><us|ms|s>" into microseconds; the suffix
// is required. Note "us"/"ms" must be tested before the bare "s" suffix.
func parseScionLatency(v string) (uint32, error) {
	var mult uint64
	var num string
	switch {
	case strings.HasSuffix(v, "us"):
		mult, num = 1, strings.TrimSuffix(v, "us")
	case strings.HasSuffix(v, "ms"):
		mult, num = 1_000, strings.TrimSuffix(v, "ms")
	case strings.HasSuffix(v, "s"):
		mult, num = 1_000_000, strings.TrimSuffix(v, "s")
	default:
		return 0, fmt.Errorf("bad svcbscionpolicy: maxlat %q needs a us/ms/s suffix", v)
	}
	n, err := strconv.ParseUint(num, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("bad svcbscionpolicy: bad maxlat %q: %w", v, err)
	}
	if n*mult > 1<<32-1 {
		return 0, fmt.Errorf("bad svcbscionpolicy: maxlat %q overflows uint32 microseconds", v)
	}
	return uint32(n * mult), nil
}

// parseScionBandwidth parses "<int><K|M|G>" into Kbit/s; the suffix is
// required.
func parseScionBandwidth(v string) (uint32, error) {
	var mult uint64
	var num string
	switch {
	case strings.HasSuffix(v, "K"):
		mult, num = 1, strings.TrimSuffix(v, "K")
	case strings.HasSuffix(v, "M"):
		mult, num = 1_000, strings.TrimSuffix(v, "M")
	case strings.HasSuffix(v, "G"):
		mult, num = 1_000_000, strings.TrimSuffix(v, "G")
	default:
		return 0, fmt.Errorf("bad svcbscionpolicy: minbw %q needs a K/M/G suffix", v)
	}
	n, err := strconv.ParseUint(num, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("bad svcbscionpolicy: bad minbw %q: %w", v, err)
	}
	if n*mult > 1<<32-1 {
		return 0, fmt.Errorf("bad svcbscionpolicy: minbw %q overflows uint32 Kbit/s", v)
	}
	return uint32(n * mult), nil
}

func (s *SVCBScionPolicy) copy() SVCBKeyValue {
	items := make([]ScionPolicyItem, len(s.Items))
	for i, it := range s.Items {
		items[i] = ScionPolicyItem{
			Prefer:           copyPtr(it.Prefer),
			MaxLatencyUs:     copyPtr(it.MaxLatencyUs),
			MinBandwidthKbps: copyPtr(it.MinBandwidthKbps),
		}
	}
	return &SVCBScionPolicy{Items: items}
}

func copyPtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
