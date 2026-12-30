package tgbridge

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	handshakeLen = 64
	skipLen      = 8
	prekeyLen    = 32
	ivLen        = 16
	protoTagPos  = 56
	dcIdxPos     = 60

	protoTagAbridged     uint32 = 0xEFEFEFEF
	protoTagIntermediate uint32 = 0xEEEEEEEE
	protoTagPadded       uint32 = 0xDDDDDDDD
)

var zero64 [64]byte

// GenerateSecret creates a fresh random 16-byte MTProto secret encoded as 32 lowercase hex chars.
func GenerateSecret() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ParseSecret normalizes a 32-hex secret (optionally prefixed with "dd") into 16 raw bytes.
func ParseSecret(raw string) ([]byte, string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(s, "dd") && len(s) == 34 {
		s = s[2:]
	}
	if len(s) != 32 {
		return nil, "", fmt.Errorf("invalid MTProto secret length (%d, want 32 hex chars)", len(s))
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		return nil, "", fmt.Errorf("invalid MTProto secret hex")
	}
	return b, s, nil
}

type parsedHandshake struct {
	DC            int
	IsMedia       bool
	IsTestDC      bool
	ProtoTag      [4]byte
	ProtoTagUint  uint32
	ClientPreIV   [48]byte // handshake[8:56]
}

// parseClientHandshake decrypts Telegram Desktop's 64-byte Obfuscated2 init header using secret16.
func parseClientHandshake(handshake []byte, secret16 []byte) (*parsedHandshake, bool) {
	if len(handshake) != handshakeLen || len(secret16) != 16 {
		return nil, false
	}
	var preIV [48]byte
	copy(preIV[:], handshake[skipLen:skipLen+prekeyLen+ivLen])

	h := sha256.New()
	h.Write(preIV[:prekeyLen])
	h.Write(secret16)
	decKey := h.Sum(nil)

	block, err := aes.NewCipher(decKey)
	if err != nil {
		return nil, false
	}
	stream := cipher.NewCTR(block, preIV[prekeyLen:])
	var decrypted [handshakeLen]byte
	stream.XORKeyStream(decrypted[:], handshake)

	tag := binary.BigEndian.Uint32(decrypted[protoTagPos : protoTagPos+4])
	if tag != protoTagAbridged && tag != protoTagIntermediate && tag != protoTagPadded {
		return nil, false
	}

	dcIdx := int16(binary.LittleEndian.Uint16(decrypted[dcIdxPos : dcIdxPos+2]))
	isMedia := dcIdx < 0
	dc := int(dcIdx)
	if dc < 0 {
		dc = -dc
	}
	isTest := false
	if dc >= 10000 {
		isTest = true
		dc -= 10000
	}
	if dc == 0 {
		dc = 2
	}
	if dc != 203 && (dc < 1 || dc > 5) {
		return nil, false
	}

	var tagBytes [4]byte
	copy(tagBytes[:], decrypted[protoTagPos:protoTagPos+4])
	return &parsedHandshake{
		DC:           dc,
		IsMedia:      isMedia,
		IsTestDC:     isTest,
		ProtoTag:     tagBytes,
		ProtoTagUint: tag,
		ClientPreIV:  preIV,
	}, true
}

func isReservedStart(b []byte) bool {
	if b[0] == 0xEF {
		return true
	}
	s4 := string(b[:4])
	switch s4 {
	case "HEAD", "POST", "GET ", "OPTI", "\xee\xee\xee\xee", "\xdd\xdd\xdd\xdd", "\x16\x03\x01\x02":
		return true
	}
	if b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 {
		return true
	}
	return false
}

// generateRelayInit constructs a fresh 64-byte standard Telegram Obfuscated2 init packet (no proxy secret).
func generateRelayInit(protoTag [4]byte, dcIdx int16) ([handshakeLen]byte, error) {
	var rnd [handshakeLen]byte
	for {
		if _, err := rand.Read(rnd[:]); err != nil {
			return rnd, err
		}
		if !isReservedStart(rnd[:]) {
			break
		}
	}

	encKey := rnd[skipLen : skipLen+prekeyLen]
	encIV := rnd[skipLen+prekeyLen : skipLen+prekeyLen+ivLen]
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return rnd, err
	}
	stream := cipher.NewCTR(block, encIV)

	var tailPlain [8]byte
	copy(tailPlain[:4], protoTag[:])
	binary.LittleEndian.PutUint16(tailPlain[4:6], uint16(dcIdx))
	_, _ = rand.Read(tailPlain[6:8])

	// Fast-forward keystream 56 bytes and encrypt tail [56:64]
	var skip [56]byte
	stream.XORKeyStream(skip[:], skip[:])
	stream.XORKeyStream(rnd[protoTagPos:handshakeLen], tailPlain[:])
	return rnd, nil
}

type cryptoCtx struct {
	cltDec cipher.Stream // decrypt client -> proxy
	cltEnc cipher.Stream // encrypt proxy -> client
	tgEnc  cipher.Stream // encrypt proxy -> telegram WS
	tgDec  cipher.Stream // decrypt telegram WS -> proxy
}

func reverse48(in [48]byte) [48]byte {
	var out [48]byte
	for i := 0; i < 48; i++ {
		out[i] = in[47-i]
	}
	return out
}

func buildCryptoCtx(clientPreIV [48]byte, secret16 []byte, relayInit [handshakeLen]byte) (*cryptoCtx, error) {
	// Client decryptor: SHA256(prekey + secret), fast-forwarded 64 bytes past init
	hDec := sha256.New()
	hDec.Write(clientPreIV[:prekeyLen])
	hDec.Write(secret16)
	cltDecBlk, err := aes.NewCipher(hDec.Sum(nil))
	if err != nil {
		return nil, err
	}
	cltDec := cipher.NewCTR(cltDecBlk, clientPreIV[prekeyLen:])
	var scratch [handshakeLen]byte
	cltDec.XORKeyStream(scratch[:], zero64[:])

	// Client encryptor: reversed 48 bytes -> SHA256(rev[:32] + secret), IV=rev[32:48]
	revClt := reverse48(clientPreIV)
	hEnc := sha256.New()
	hEnc.Write(revClt[:prekeyLen])
	hEnc.Write(secret16)
	cltEncBlk, err := aes.NewCipher(hEnc.Sum(nil))
	if err != nil {
		return nil, err
	}
	cltEnc := cipher.NewCTR(cltEncBlk, revClt[prekeyLen:])

	// Telegram WS encryptor: raw key/iv from relayInit[8:56], fast-forwarded 64 bytes past relayInit
	var relayPreIV [48]byte
	copy(relayPreIV[:], relayInit[skipLen:skipLen+prekeyLen+ivLen])
	tgEncBlk, err := aes.NewCipher(relayPreIV[:prekeyLen])
	if err != nil {
		return nil, err
	}
	tgEnc := cipher.NewCTR(tgEncBlk, relayPreIV[prekeyLen:])
	tgEnc.XORKeyStream(scratch[:], zero64[:])

	// Telegram WS decryptor: reversed relayPreIV
	revRelay := reverse48(relayPreIV)
	tgDecBlk, err := aes.NewCipher(revRelay[:prekeyLen])
	if err != nil {
		return nil, err
	}
	tgDec := cipher.NewCTR(tgDecBlk, revRelay[prekeyLen:])

	return &cryptoCtx{
		cltDec: cltDec,
		cltEnc: cltEnc,
		tgEnc:  tgEnc,
		tgDec:  tgDec,
	}, nil
}

// msgSplitter segments a re-encrypted MTProto byte stream into exact per-packet WebSocket frames
// so Telegram's WebSocket endpoint receives clean message boundaries.
type msgSplitter struct {
	proto     uint32
	cipherBuf []byte
	plainBuf  []byte
	disabled  bool
}

func newMsgSplitter(proto uint32) *msgSplitter {
	return &msgSplitter{proto: proto}
}

const (
	maxSplitBufBytes    = 4 << 20   // 4 MiB safety cap per direction
	shrinkSplitBufBytes = 128 << 10 // release oversized backing arrays once drained
)

func (s *msgSplitter) split(cipherChunk, plainChunk []byte) [][]byte {
	if len(cipherChunk) == 0 {
		return nil
	}
	if s.disabled {
		cp := append([]byte(nil), cipherChunk...)
		return [][]byte{cp}
	}
	if uint64(len(s.cipherBuf))+uint64(len(cipherChunk)) > maxSplitBufBytes ||
		uint64(len(s.plainBuf))+uint64(len(plainChunk)) > maxSplitBufBytes {
		var out [][]byte
		if len(s.cipherBuf) > 0 {
			out = append(out, append([]byte(nil), s.cipherBuf...))
		}
		out = append(out, append([]byte(nil), cipherChunk...))
		s.cipherBuf = nil
		s.plainBuf = nil
		s.disabled = true
		return out
	}
	s.cipherBuf = append(s.cipherBuf, cipherChunk...)
	s.plainBuf = append(s.plainBuf, plainChunk...)

	var parts [][]byte
	off := 0
	total := len(s.cipherBuf)
	for off < total {
		pktLen, ready := s.nextPacketLen(off, total-off)
		if !ready {
			break
		}
		if pktLen <= 0 || uint64(pktLen) > maxSplitBufBytes {
			cp := append([]byte(nil), s.cipherBuf[off:]...)
			parts = append(parts, cp)
			off = total
			s.disabled = true
			break
		}
		cp := append([]byte(nil), s.cipherBuf[off:off+pktLen]...)
		parts = append(parts, cp)
		off += pktLen
	}
	if off > 0 {
		rem := total - off
		if rem == 0 {
			if cap(s.cipherBuf) > shrinkSplitBufBytes {
				s.cipherBuf = nil
				s.plainBuf = nil
			} else {
				s.cipherBuf = s.cipherBuf[:0]
				s.plainBuf = s.plainBuf[:0]
			}
		} else {
			s.cipherBuf = append(s.cipherBuf[:0], s.cipherBuf[off:]...)
			s.plainBuf = append(s.plainBuf[:0], s.plainBuf[off:]...)
		}
	}
	return parts
}

func (s *msgSplitter) flush() []byte {
	if len(s.cipherBuf) == 0 {
		return nil
	}
	out := append([]byte(nil), s.cipherBuf...)
	s.cipherBuf = s.cipherBuf[:0]
	s.plainBuf = s.plainBuf[:0]
	return out
}

func (s *msgSplitter) nextPacketLen(off, avail int) (int, bool) {
	if avail <= 0 {
		return 0, false
	}
	switch s.proto {
	case protoTagAbridged:
		first := s.plainBuf[off]
		var payloadLen uint64
		var hdrLen uint64
		if first == 0x7F || first == 0xFF {
			if avail < 4 {
				return 0, false
			}
			words := uint64(s.plainBuf[off+1]) | uint64(s.plainBuf[off+2])<<8 | uint64(s.plainBuf[off+3])<<16
			payloadLen = words * 4
			hdrLen = 4
		} else {
			payloadLen = uint64(first&0x7F) * 4
			hdrLen = 1
		}
		if payloadLen == 0 || hdrLen+payloadLen > maxSplitBufBytes {
			return 0, true
		}
		pktLen := int(hdrLen + payloadLen)
		if avail < pktLen {
			return 0, false
		}
		return pktLen, true
	case protoTagIntermediate, protoTagPadded:
		if avail < 4 {
			return 0, false
		}
		payloadLen := uint64(binary.LittleEndian.Uint32(s.plainBuf[off:off+4]) & 0x7FFFFFFF)
		if payloadLen == 0 || 4+payloadLen > maxSplitBufBytes {
			return 0, true
		}
		pktLen := int(4 + payloadLen)
		if avail < pktLen {
			return 0, false
		}
		return pktLen, true
	default:
		return 0, true
	}
}
