// JA4 fingerprinting (FoxIO) from a raw TLS ClientHello handshake
// message — the bytes carried in the XNAP "ch-raw" field (full handshake
// message including its 4-byte header).
//
// The implementation intentionally mirrors ngx_http_xngin_ja4() in the
// nginx module, following the FoxIO spec (technical_details/JA4.md), so
// an agent-computed JA4 matches the engine's own "ja4" NOTIFY field and
// $xngin_ja4 variable for the same ClientHello.
//
// One caveat: ch-raw carries only the handshake message, not the TLS
// record header, so the record-layer "Protocol Version" the spec prefers
// as the version fallback is not visible here — the CH legacy_version is
// used instead (identical on all conforming clients). The engine uses
// the real record version when its msg callback captured one.
package xngin

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
)

// errBadCH is returned when ch is not a parseable ClientHello message.
var errBadCH = errors.New("xngin: malformed client_hello")

func isGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && v>>8 == v&0xff
}

func sha12(b []byte) string {
	if len(b) == 0 {
		return "000000000000" // matches the module's empty-list hash
	}
	d := sha256.Sum256(b)
	return fmt.Sprintf("%x", d[:6])
}

func hex4list(vals []uint16) []byte {
	out := make([]byte, 0, len(vals)*5)
	for i, v := range vals {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, fmt.Sprintf("%04x", v)...)
	}
	return out
}

func ja4Version(ver uint16) string {
	switch ver {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	}
	return "00"
}

type chReader struct {
	b []byte
	p int
}

func (r *chReader) bytes(n int) ([]byte, error) {
	if n < 0 || r.p+n > len(r.b) {
		return nil, errBadCH
	}
	out := r.b[r.p : r.p+n]
	r.p += n
	return out, nil
}

func (r *chReader) u8() (int, error) {
	b, err := r.bytes(1)
	if err != nil {
		return 0, err
	}
	return int(b[0]), nil
}

func (r *chReader) u16() (uint16, error) {
	b, err := r.bytes(2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// parsedCH holds the ClientHello fields JA4-family fingerprints need.
type parsedCH struct {
	highest  uint16
	ciphers  []uint16 // GREASE removed (sorted by caller)
	exts     []uint16 // for JA4_c (sorted later, excl SNI/ALPN)
	extTotal int      // non-GREASE ext count incl. SNI/ALPN
	extOne   []uint16 // JA4one list: exts minus dynamic (sorted later)
	sigAlgs  []uint16 // original order
	sniSeen  bool
	alpn     [2]byte
}

// "dynamic" extensions vary between fresh and resumed handshakes and
// are excluded from JA4one's count and hash: pre_shared_key, padding.
var ja4DynamicExt = map[uint16]bool{0x0029: true, 0x0015: true}

func parseClientHello(ch []byte) (*parsedCH, error) {
	if len(ch) < 4 || ch[0] != 0x01 { // client_hello msg type
		return nil, errBadCH
	}
	hlen := int(ch[1])<<16 | int(ch[2])<<8 | int(ch[3])
	if hlen+4 > len(ch) {
		return nil, errBadCH
	}

	r := &chReader{b: ch[4 : 4+hlen]}

	verBytes, err := r.bytes(2)
	if err != nil {
		return nil, err
	}
	pc := &parsedCH{highest: binary.BigEndian.Uint16(verBytes),
		alpn: [2]byte{'0', '0'}}

	if _, err = r.bytes(32); err != nil { // random
		return nil, err
	}
	sidLen, err := r.u8()
	if err != nil {
		return nil, err
	}
	if _, err = r.bytes(sidLen); err != nil { // session_id
		return nil, err
	}

	csLen, err := r.u16()
	if err != nil {
		return nil, err
	}
	csBytes, err := r.bytes(int(csLen))
	if err != nil {
		return nil, err
	}
	for i := 0; i+1 < len(csBytes); i += 2 {
		cs := binary.BigEndian.Uint16(csBytes[i:])
		if !isGREASE(cs) {
			pc.ciphers = append(pc.ciphers, cs)
		}
	}

	compLen, err := r.u8()
	if err != nil {
		return nil, err
	}
	if _, err = r.bytes(compLen); err != nil { // compression methods
		return nil, err
	}

	// the extension block is optional — a CH that ends after the
	// compression methods still fingerprints (empty ext lists)
	extLen, err := r.u16()
	if err != nil {
		return pc, nil
	}
	extBytes, err := r.bytes(int(extLen))
	if err != nil {
		return pc, nil
	}

	er := &chReader{b: extBytes}

	for er.p+4 <= len(er.b) {
		etype, _ := er.u16()
		dlen, _ := er.u16()
		data, derr := er.bytes(int(dlen))
		if derr != nil {
			return nil, errBadCH
		}
		if isGREASE(etype) {
			continue
		}
		pc.extTotal++

		switch etype {
		case 0x0000: // server_name — spec flags 'd' on mere presence
			pc.sniSeen = true
		case 0x0010: // ALPN — counts toward extTotal, excluded from JA4_c
			// spec: first+last char of the FIRST value — an empty first
			// value stays "00"; GREASE hex-encodes ('1a'), it does not
			// skip to the next value
			if len(data) >= 3 {
				listLen := int(data[0])<<8 | int(data[1])
				pl := int(data[2])
				if pl > 0 && pl <= listLen && 3+pl <= len(data) {
					first, lastc := data[3], data[3+pl-1]
					if isAlnum(first) && isAlnum(lastc) {
						pc.alpn[0], pc.alpn[1] = first, lastc
					} else {
						pc.alpn[0] = "0123456789abcdef"[first>>4]
						pc.alpn[1] = "0123456789abcdef"[lastc&0x0f]
					}
				}
			}
		case 0x002b: // supported_versions
			if len(data) >= 3 {
				listLen := int(data[0])
				var maxV uint16
				for i := 1; i+1 < len(data) && i < 1+listLen; i += 2 {
					v := binary.BigEndian.Uint16(data[i:])
					if !isGREASE(v) && v > maxV {
						maxV = v
					}
				}
				if maxV > 0 {
					pc.highest = maxV
				}
			}
		case 0x000d: // signature_algorithms
			if len(data) >= 2 {
				listLen := int(data[0])<<8 | int(data[1])
				for i := 2; i+1 < len(data) && i < 2+listLen; i += 2 {
					sa := binary.BigEndian.Uint16(data[i:])
					if !isGREASE(sa) {
						pc.sigAlgs = append(pc.sigAlgs, sa)
					}
				}
			}
		}

		// SNI and ALPN count toward JA4_a but are excluded from JA4_c
		if etype != 0x0000 && etype != 0x0010 {
			pc.exts = append(pc.exts, etype)
			if !ja4DynamicExt[etype] {
				pc.extOne = append(pc.extOne, etype)
			}
		}
	}

	return pc, nil
}

func (pc *parsedCH) head(extCount int, transport byte) string {
	sniChar := byte('i')
	if pc.sniSeen {
		sniChar = 'd'
	}
	cc, ec := len(pc.ciphers), extCount
	if cc > 99 {
		cc = 99
	}
	if ec > 99 {
		ec = 99
	}

	return fmt.Sprintf("%c%c%c%c%02d%02d%c%c",
		transport,
		ja4Version(pc.highest)[0], ja4Version(pc.highest)[1], sniChar,
		cc, ec, pc.alpn[0], pc.alpn[1])
}

// ComputeJA4 computes the JA4 and JA4_r fingerprints of a raw TLS
// ClientHello handshake message (4-byte handshake header included).
//
//	ja4  = a_b_c           e.g. t13d1516h2_8daaf6152771_b1da8ab2d16f
//	ja4r = a_ciphers_exts[_sigalgs]  (sigalgs section only when present)
func ComputeJA4(ch []byte) (ja4 string, ja4r string, err error) {
	return ComputeJA4Transport(ch, 't')
}

// ComputeJA4Transport is ComputeJA4 with an explicit JA4_a transport
// char: 't' TLS over TCP, 'q' QUIC, 'd' DTLS.
func ComputeJA4Transport(ch []byte, transport byte) (ja4 string, ja4r string, err error) {
	pc, err := parseClientHello(ch)
	if err != nil {
		return "", "", err
	}

	sort.Slice(pc.ciphers, func(i, j int) bool { return pc.ciphers[i] < pc.ciphers[j] })
	sort.Slice(pc.exts, func(i, j int) bool { return pc.exts[i] < pc.exts[j] })

	a := pc.head(pc.extTotal, transport)

	bRaw := hex4list(pc.ciphers)
	eRaw := hex4list(pc.exts)
	dRaw := hex4list(pc.sigAlgs)

	// spec: sig-algs are appended with a '_' delimiter only when present;
	// an empty sorted extension list yields 000000000000 regardless.
	cHash := "000000000000"
	if len(pc.exts) > 0 {
		cIn := eRaw
		if len(pc.sigAlgs) > 0 {
			cIn = append(cIn, '_')
			cIn = append(cIn, dRaw...)
		}
		cHash = sha12(cIn)
	}

	// JA4_r: a_ciphers_extensions + _sigalgs only when sig-algs exist
	ja4 = fmt.Sprintf("%s_%s_%s", a, sha12(bRaw), cHash)
	ja4r = fmt.Sprintf("%s_%s_%s", a, bRaw, eRaw)
	if len(dRaw) > 0 {
		ja4r += "_" + string(dRaw)
	}
	return ja4, ja4r, nil
}

// ComputeJA4One computes the JA4one and JA4one_r fingerprints — JA4 with
// the "dynamic" extensions (pre_shared_key 0x0029, padding 0x0015)
// dropped from the extension count and hash, which makes it stable
// across fresh vs resumed handshakes. JA4one_c hashes the extension
// list alone; signature algorithms never join it.
func ComputeJA4One(ch []byte) (ja4one string, ja4oner string, err error) {
	return ComputeJA4OneTransport(ch, 't')
}

// ComputeJA4OneTransport is ComputeJA4One with an explicit JA4_a
// transport char ('q' for QUIC handshakes).
func ComputeJA4OneTransport(ch []byte, transport byte) (ja4one string, ja4oner string, err error) {
	pc, err := parseClientHello(ch)
	if err != nil {
		return "", "", err
	}

	sort.Slice(pc.ciphers, func(i, j int) bool { return pc.ciphers[i] < pc.ciphers[j] })
	sort.Slice(pc.extOne, func(i, j int) bool { return pc.extOne[i] < pc.extOne[j] })

	a := pc.head(len(pc.extOne), transport)

	bRaw := hex4list(pc.ciphers)
	oRaw := hex4list(pc.extOne)
	dRaw := hex4list(pc.sigAlgs)

	ja4one = fmt.Sprintf("%s_%s_%s", a, sha12(bRaw), sha12(oRaw))
	ja4oner = fmt.Sprintf("%s_%s_%s", a, bRaw, oRaw)
	if len(dRaw) > 0 {
		ja4oner += "_" + string(dRaw)
	}
	return ja4one, ja4oner, nil
}
