package dns

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
)

const (
	typeNS    uint16 = 2
	typeCNAME uint16 = 5
	typeSOA   uint16 = 6
	typePTR   uint16 = 12
	typeMX    uint16 = 15
	typeTXT   uint16 = 16
	typeSRV   uint16 = 33
	typeDNAME uint16 = 39
	typeOPT   uint16 = 41
	typeRRSIG uint16 = 46
	typeSVCB  uint16 = 64
	typeCAA   uint16 = 257

	svcbKeyALPN uint16 = 1
)

// SanitizeHTTPSResponse inspects an RFC 1035 DNS reply and removes RFC 9460 SvcParams
// from Type 65 HTTPS records when requested:
//   - stripECH removes SvcParam key=5 ("ech"), preventing TSPU from dropping connections to cloudflare-ech.com.
//   - stripH3 removes "h3" / "h3-*" tokens from SvcParam key=1 ("alpn") so browsers skip blocked QUIC UDP 443 immediately.
//
// Safety guarantee: returns (msg, false) with zero allocations if no RR requires changes.
// When rebuilding, all DNS owner names and embedded pointer-capable RDATA names are fully
// decompressed so no RFC 1035 compression pointer can ever become invalid after byte removal.
func SanitizeHTTPSResponse(msg []byte, stripECH, stripH3 bool) ([]byte, bool) {
	if len(msg) < 12 || (!stripECH && !stripH3) {
		return msg, false
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	nsCount := int(binary.BigEndian.Uint16(msg[8:10]))
	arCount := int(binary.BigEndian.Uint16(msg[10:12]))
	if anCount == 0 && arCount == 0 {
		return msg, false
	}

	// Pass 1: read-only check to avoid rebuilding packets that do not need modification.
	pos := 12
	for i := 0; i < qdCount; i++ {
		next, err := skipDNSName(msg, pos)
		if err != nil || next+4 > len(msg) {
			return msg, false
		}
		pos = next + 4
	}
	needsChange := false
	anStart := pos
	for i := 0; i < anCount; i++ {
		next, err := skipDNSName(msg, pos)
		if err != nil || next+10 > len(msg) {
			return msg, false
		}
		rrType := binary.BigEndian.Uint16(msg[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(msg) {
			return msg, false
		}
		if rrType == TypeHTTPS {
			if _, changed, ok := sanitizeHTTPSRData(msg[rdataStart:rdataEnd], stripECH, stripH3); ok && changed {
				needsChange = true
			}
		}
		pos = rdataEnd
	}

	// Skip Authority section; locate EDNS0 OPT and check Additional Type 65 HTTPS records.
	for i := 0; i < nsCount; i++ {
		next, err := skipDNSName(msg, pos)
		if err != nil || next+10 > len(msg) {
			return msg, false
		}
		rdLen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		pos = next + 10 + rdLen
		if pos > len(msg) {
			return msg, false
		}
	}
	arStart := pos
	var optRecords [][]byte
	for i := 0; i < arCount; i++ {
		rrStart := pos
		next, err := skipDNSName(msg, pos)
		if err != nil || next+10 > len(msg) {
			break
		}
		rrType := binary.BigEndian.Uint16(msg[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataStart := next + 10
		rrEnd := rdataStart + rdLen
		if rrEnd > len(msg) {
			break
		}
		if rrType == TypeHTTPS {
			if _, changed, ok := sanitizeHTTPSRData(msg[rdataStart:rrEnd], stripECH, stripH3); ok && changed {
				needsChange = true
			}
		}
		// OPT owner name must be root (single 0x00 byte) -> zero compression pointers inside header
		if rrType == typeOPT && next == rrStart+1 && msg[rrStart] == 0 {
			optRecords = append(optRecords, msg[rrStart:rrEnd])
		}
		pos = rrEnd
	}
	if !needsChange {
		return msg, false
	}

	// Pass 2: rebuild header + decompressed Questions + decompressed/sanitized Answers (stripping RRSIG) + preserved OPT/sanitized Additional HTTPS.
	var rebuiltAnswers bytes.Buffer
	keptAnswers := uint16(0)
	var rebuiltAdd bytes.Buffer
	keptAdd := uint16(0)

	pos = anStart
	for i := 0; i < anCount; i++ {
		owner, next, err := readDecompressedDNSName(msg, pos)
		if err != nil || next+10 > len(msg) {
			return msg, false
		}
		rrType := binary.BigEndian.Uint16(msg[next : next+2])
		rrClass := binary.BigEndian.Uint16(msg[next+2 : next+4])
		rrTTL := binary.BigEndian.Uint32(msg[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(msg) {
			return msg, false
		}

		// Strip RRSIG whenever rewriting records so DNSSEC never forces fail-open return of raw ECH/h3.
		if rrType == typeRRSIG {
			pos = rdataEnd
			continue
		}

		var newRData []byte
		switch rrType {
		case TypeHTTPS:
			san, _, ok := sanitizeHTTPSRData(msg[rdataStart:rdataEnd], stripECH, stripH3)
			if !ok {
				return msg, false
			}
			newRData = san
		case TypeA, TypeAAAA, typeTXT, typeSVCB, typeCAA:
			newRData = msg[rdataStart:rdataEnd]
		case typeCNAME, typeNS, typePTR, typeDNAME:
			target, p2, derr := readDecompressedDNSName(msg, rdataStart)
			if derr != nil || p2 > rdataEnd {
				return msg, false
			}
			var rb bytes.Buffer
			writeWireDNSName(&rb, target)
			newRData = rb.Bytes()
		case typeMX:
			if rdLen < 3 {
				return msg, false
			}
			exch, p2, derr := readDecompressedDNSName(msg, rdataStart+2)
			if derr != nil || p2 > rdataEnd {
				return msg, false
			}
			var rb bytes.Buffer
			rb.Write(msg[rdataStart : rdataStart+2])
			writeWireDNSName(&rb, exch)
			newRData = rb.Bytes()
		case typeSRV:
			if rdLen < 7 {
				return msg, false
			}
			target, p2, derr := readDecompressedDNSName(msg, rdataStart+6)
			if derr != nil || p2 > rdataEnd {
				return msg, false
			}
			var rb bytes.Buffer
			rb.Write(msg[rdataStart : rdataStart+6])
			writeWireDNSName(&rb, target)
			newRData = rb.Bytes()
		case typeSOA:
			mname, p2, derr := readDecompressedDNSName(msg, rdataStart)
			if derr != nil || p2 > rdataEnd {
				return msg, false
			}
			rname, p3, derr := readDecompressedDNSName(msg, p2)
			if derr != nil || p3+20 > rdataEnd {
				return msg, false
			}
			var rb bytes.Buffer
			writeWireDNSName(&rb, mname)
			writeWireDNSName(&rb, rname)
			rb.Write(msg[p3 : p3+20])
			newRData = rb.Bytes()
		default:
			// Unknown RR type might embed compression pointers; bail out safely without mutating.
			return msg, false
		}

		if len(newRData) > 65535 {
			return msg, false
		}
		writeWireDNSName(&rebuiltAnswers, owner)
		var meta [10]byte
		binary.BigEndian.PutUint16(meta[0:2], rrType)
		binary.BigEndian.PutUint16(meta[2:4], rrClass)
		binary.BigEndian.PutUint32(meta[4:8], rrTTL)
		binary.BigEndian.PutUint16(meta[8:10], uint16(len(newRData)))
		rebuiltAnswers.Write(meta[:])
		rebuiltAnswers.Write(newRData)
		keptAnswers++
		pos = rdataEnd
	}

	// Sanitize any Additional Type 65 HTTPS records and preserve EDNS0 OPT records.
	pos = arStart
	for i := 0; i < arCount; i++ {
		owner, next, err := readDecompressedDNSName(msg, pos)
		if err != nil || next+10 > len(msg) {
			break
		}
		rrType := binary.BigEndian.Uint16(msg[next : next+2])
		rrClass := binary.BigEndian.Uint16(msg[next+2 : next+4])
		rrTTL := binary.BigEndian.Uint32(msg[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(msg) {
			break
		}
		if rrType == TypeHTTPS {
			san, _, ok := sanitizeHTTPSRData(msg[rdataStart:rdataEnd], stripECH, stripH3)
			if ok && len(san) <= 65535 {
				writeWireDNSName(&rebuiltAdd, owner)
				var meta [10]byte
				binary.BigEndian.PutUint16(meta[0:2], rrType)
				binary.BigEndian.PutUint16(meta[2:4], rrClass)
				binary.BigEndian.PutUint32(meta[4:8], rrTTL)
				binary.BigEndian.PutUint16(meta[8:10], uint16(len(san)))
				rebuiltAdd.Write(meta[:])
				rebuiltAdd.Write(san)
				keptAdd++
			}
		}
		pos = rdataEnd
	}
	for _, opt := range optRecords {
		rebuiltAdd.Write(opt)
		keptAdd++
	}

	var out bytes.Buffer
	out.Grow(len(msg))
	var hdr [12]byte
	copy(hdr[:], msg[:12])
	binary.BigEndian.PutUint16(hdr[6:8], keptAnswers)
	binary.BigEndian.PutUint16(hdr[8:10], 0) // NSCOUNT = 0 (avoid dangling pointers in authority)
	binary.BigEndian.PutUint16(hdr[10:12], keptAdd)
	out.Write(hdr[:])

	pos = 12
	for i := 0; i < qdCount; i++ {
		qname, next, err := readDecompressedDNSName(msg, pos)
		if err != nil || next+4 > len(msg) {
			return msg, false
		}
		writeWireDNSName(&out, qname)
		out.Write(msg[next : next+4])
		pos = next + 4
	}
	out.Write(rebuiltAnswers.Bytes())
	out.Write(rebuiltAdd.Bytes())
	return out.Bytes(), true
}

func sanitizeHTTPSRData(rdata []byte, stripECH, stripH3 bool) ([]byte, bool, bool) {
	if len(rdata) < 3 {
		return rdata, false, false
	}
	priority := binary.BigEndian.Uint16(rdata[0:2])
	if priority == 0 {
		// AliasMode: no SvcParams to sanitize.
		return rdata, false, true
	}
	// RFC 9460 §2.2: TargetName in SVCB/HTTPS RDATA MUST be uncompressed wire format.
	rpos, err := skipUncompressedDNSName(rdata, 2)
	if err != nil {
		return rdata, false, false
	}

	var out bytes.Buffer
	out.Grow(len(rdata))
	out.Write(rdata[:rpos])
	changed := false

	for rpos < len(rdata) {
		if rpos+4 > len(rdata) {
			return rdata, false, false
		}
		key := binary.BigEndian.Uint16(rdata[rpos : rpos+2])
		valLen := int(binary.BigEndian.Uint16(rdata[rpos+2 : rpos+4]))
		rpos += 4
		if rpos+valLen > len(rdata) {
			return rdata, false, false
		}
		val := rdata[rpos : rpos+valLen]
		rpos += valLen

		if stripECH && key == svcbKeyECH {
			changed = true
			continue
		}
		if stripH3 && key == svcbKeyALPN {
			filtered, mod, ok := stripH3FromALPN(val)
			if !ok {
				// Leave malformed ALPN untouched rather than corrupting the packet.
				writeSvcParam(&out, key, val)
				continue
			}
			if mod {
				changed = true
				if len(filtered) == 0 {
					continue
				}
				writeSvcParam(&out, key, filtered)
				continue
			}
		}
		writeSvcParam(&out, key, val)
	}
	if !changed {
		return rdata, false, true
	}
	return out.Bytes(), true, true
}

func writeSvcParam(out *bytes.Buffer, key uint16, val []byte) {
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], key)
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(val)))
	out.Write(hdr[:])
	out.Write(val)
}

func stripH3FromALPN(val []byte) ([]byte, bool, bool) {
	var out bytes.Buffer
	pos := 0
	modified := false
	for pos < len(val) {
		l := int(val[pos])
		pos++
		if l == 0 || pos+l > len(val) {
			return nil, false, false
		}
		proto := val[pos : pos+l]
		pos += l
		pl := strings.ToLower(string(proto))
		if pl == "h3" || strings.HasPrefix(pl, "h3-") || strings.HasPrefix(pl, "h3q") {
			modified = true
			continue
		}
		out.WriteByte(byte(l))
		out.Write(proto)
	}
	if !modified {
		return val, false, true
	}
	return out.Bytes(), true, true
}

func readDecompressedDNSName(msg []byte, offset int) ([]string, int, error) {
	var labels []string
	pos := offset
	nextPos := -1
	jumped := false
	totalLen := 1 // root null byte
	for jumps := 0; jumps < 32; jumps++ {
		if pos >= len(msg) {
			return nil, 0, errors.New("dns name out of bounds")
		}
		l := int(msg[pos])
		if l == 0 {
			if !jumped {
				nextPos = pos + 1
			}
			return labels, nextPos, nil
		}
		if l&0xC0 == 0xC0 {
			if pos+1 >= len(msg) {
				return nil, 0, errors.New("truncated dns compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[pos:pos+2]) & 0x3FFF)
			if ptr >= len(msg) || ptr >= pos {
				return nil, 0, errors.New("invalid dns compression pointer")
			}
			if !jumped {
				nextPos = pos + 2
				jumped = true
			}
			pos = ptr
			continue
		}
		if l&0xC0 != 0 || pos+1+l > len(msg) {
			return nil, 0, errors.New("invalid dns label")
		}
		totalLen += l + 1
		if totalLen > 255 {
			return nil, 0, errors.New("dns name exceeds 255 bytes")
		}
		labels = append(labels, string(msg[pos+1:pos+1+l]))
		pos += 1 + l
	}
	return nil, 0, errors.New("dns compression pointer loop")
}

func writeWireDNSName(out *bytes.Buffer, labels []string) {
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			continue
		}
		out.WriteByte(byte(len(lbl)))
		out.WriteString(lbl)
	}
	out.WriteByte(0)
}
