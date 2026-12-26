package snmpsim

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
)

// LoadSnmprec reads snmpsim's .snmprec format into a MIB.
//
// The format is one variable per line: OID|tag|value, where tag is the ASN.1 tag
// number and a trailing "x" marks a hex-encoded value. It is supported here so that a
// recording taken from real hardware — `snmprec.py` against a live switch, or any of
// the public recorded-device corpora — can be replayed without being re-typed as Go.
// That matters because the fixtures in this package are an honest approximation of
// real agents, and an approximation is not the same as the thing.
func LoadSnmprec(r io.Reader, m *MIB) (int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	n, line := 0, 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		parts := strings.SplitN(text, "|", 3)
		if len(parts) != 3 {
			return n, fmt.Errorf("line %d: expected OID|tag|value", line)
		}
		oid, err := ParseOID(parts[0])
		if err != nil {
			return n, fmt.Errorf("line %d: %w", line, err)
		}
		v, err := parseSnmprecValue(parts[1], parts[2])
		if err != nil {
			return n, fmt.Errorf("line %d (%s): %w", line, parts[0], err)
		}
		m.Set(oid, v)
		n++
	}
	return n, sc.Err()
}

// LoadSnmprecFile is LoadSnmprec for a path.
func LoadSnmprecFile(path string, m *MIB) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return LoadSnmprec(f, m)
}

func parseSnmprecValue(tagSpec, raw string) (Value, error) {
	tagSpec = strings.TrimSpace(tagSpec)
	isHex := strings.HasSuffix(tagSpec, "x")
	tagSpec = strings.TrimSuffix(tagSpec, "x")

	tagNum, err := strconv.Atoi(tagSpec)
	if err != nil {
		return Value{}, fmt.Errorf("bad tag %q", tagSpec)
	}

	decoded := []byte(raw)
	if isHex {
		b, err := hex.DecodeString(strings.ReplaceAll(raw, " ", ""))
		if err != nil {
			return Value{}, fmt.Errorf("bad hex value: %w", err)
		}
		decoded = b
	}

	// snmpsim uses the ASN.1 tag numbers, not the BER tag bytes.
	switch tagNum {
	case 2: // Integer32
		n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil {
			return Value{}, fmt.Errorf("bad integer %q", raw)
		}
		if n < 0 {
			return Value{Tag: tagInteger, Signed: n}, nil
		}
		return Value{Tag: tagInteger, Int: uint64(n)}, nil
	case 4: // OctetString
		return Value{Tag: tagOctetStr, Str: decoded}, nil
	case 5: // Null
		return Value{Tag: tagNull}, nil
	case 6: // ObjectIdentifier
		o, err := ParseOID(raw)
		if err != nil {
			return Value{}, err
		}
		return Value{Tag: tagOID, OID: o}, nil
	case 64: // IpAddress
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil && len(decoded) == 4 {
			ip = net.IPv4(decoded[0], decoded[1], decoded[2], decoded[3])
		}
		if ip == nil {
			return Value{}, fmt.Errorf("bad IP %q", raw)
		}
		return Value{Tag: tagIPAddress, IP: ip}, nil
	case 65, 66, 67, 70: // Counter32, Gauge32, TimeTicks, Counter64
		n, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
		if err != nil {
			return Value{}, fmt.Errorf("bad unsigned %q", raw)
		}
		berTag := map[int]byte{
			65: tagCounter32, 66: tagGauge32, 67: tagTimeTicks, 70: tagCounter64,
		}[tagNum]
		return Value{Tag: berTag, Int: n}, nil
	case 68: // Opaque
		return Value{Tag: tagOpaque, Str: decoded}, nil
	default:
		return Value{}, fmt.Errorf("unsupported tag %d", tagNum)
	}
}

// WriteSnmprec dumps a MIB in .snmprec form.
//
// This closes the loop: a device simulated here can be exported, and a device
// recorded from real kit can be imported, in the same format the standard tooling
// uses. A fixture that cannot leave the repository is a fixture nobody will maintain.
func WriteSnmprec(m *MIB, w io.Writer) error {
	m.mu.RLock()
	oids := make([]OID, len(m.oids))
	copy(oids, m.oids)
	vals := make(map[string]Value, len(m.vals))
	for k, v := range m.vals {
		vals[k] = v
	}
	m.mu.RUnlock()

	bw := bufio.NewWriter(w)
	for _, o := range oids {
		v := vals[o.String()]
		tag, body, err := snmprecFieldsFor(v)
		if err != nil {
			return fmt.Errorf("%s: %w", o, err)
		}
		if _, err := fmt.Fprintf(bw, "%s|%s|%s\n", o, tag, body); err != nil {
			return err
		}
	}
	return bw.Flush()
}

func snmprecFieldsFor(v Value) (string, string, error) {
	switch v.Tag {
	case tagInteger:
		if v.Signed != 0 {
			return "2", strconv.FormatInt(v.Signed, 10), nil
		}
		return "2", strconv.FormatUint(v.Int, 10), nil
	case tagOctetStr:
		if !isPrintable(v.Str) {
			return "4x", hex.EncodeToString(v.Str), nil
		}
		return "4", string(v.Str), nil
	case tagNull:
		return "5", "", nil
	case tagOID:
		return "6", v.OID.String(), nil
	case tagIPAddress:
		ip := v.IP.To4()
		if ip == nil {
			ip = net.IPv4zero.To4()
		}
		return "64", ip.String(), nil
	case tagCounter32:
		return "65", strconv.FormatUint(v.Int, 10), nil
	case tagGauge32:
		return "66", strconv.FormatUint(v.Int, 10), nil
	case tagTimeTicks:
		return "67", strconv.FormatUint(v.Int, 10), nil
	case tagCounter64:
		return "70", strconv.FormatUint(v.Int, 10), nil
	case tagOpaque:
		return "68x", hex.EncodeToString(v.Str), nil
	default:
		return "", "", fmt.Errorf("cannot represent tag 0x%02x", v.Tag)
	}
}

func isPrintable(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}
