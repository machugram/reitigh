package dns

import (
	"errors"
	"fmt"
	"strings"
)

// Domain names in DNS are encoded as a sequence of length-prefixed labels
// terminated by a zero-length label. To save space, RFC 1035 §4.1.4 allows a
// name to end with a "compression pointer": two bytes whose top two bits are
// set, with the remaining 14 bits giving an offset (from the start of the
// message) at which the rest of the name can be found.
//
// Compression makes parsing stateful — you cannot decode a name in isolation,
// you need the whole message buffer. It is also the classic place for malformed
// or malicious packets to send a parser into an infinite loop, so the decoder
// below caps the number of pointer jumps it will follow.

const (
	// maxNameLen is the maximum length of a domain name in presentation form.
	maxNameLen = 255
	// maxLabelLen is the maximum length of a single label.
	maxLabelLen = 63
	// ptrMask marks the two high bits of a length octet as a compression pointer.
	ptrMask = 0xC0
	// maxPointers bounds pointer chasing to defeat compression loops.
	maxPointers = 64
)

var errPointerLoop = errors.New("dns: too many compression pointers (possible loop)")

// encodeName writes name to buf in DNS wire format. Names are treated
// case-insensitively on the wire but we preserve the caller's casing. The root
// (".") and empty string both encode to a single zero octet.
//
// This implementation does not emit compression pointers — it always writes the
// fully expanded name. That is wasteful but always correct, and queries we
// originate are tiny.
func encodeName(buf []byte, name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return append(buf, 0), nil
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 {
			return nil, fmt.Errorf("dns: empty label in %q", name)
		}
		if len(label) > maxLabelLen {
			return nil, fmt.Errorf("dns: label %q exceeds %d bytes", label, maxLabelLen)
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	return append(buf, 0), nil
}

// decodeName reads a domain name starting at offset within the full message
// msg. It returns the name in presentation form (labels joined by dots, with a
// trailing dot) and the offset of the first byte *after* the name in its
// original position — which, when compression pointers are involved, is not the
// same as where the name's bytes ended.
func decodeName(msg []byte, offset int) (string, int, error) {
	var labels []string
	// next tracks where parsing continues in the caller's stream. Once we follow
	// the first pointer, the "real" cursor stops advancing and we only read.
	next := -1
	pointers := 0
	total := 0

	for {
		if offset >= len(msg) {
			return "", 0, errors.New("dns: name extends past end of message")
		}
		b := msg[offset]

		switch {
		case b&ptrMask == ptrMask:
			// Compression pointer: combine the low 6 bits of this octet with the
			// next octet to form a 14-bit offset.
			if offset+1 >= len(msg) {
				return "", 0, errors.New("dns: truncated compression pointer")
			}
			pointers++
			if pointers > maxPointers {
				return "", 0, errPointerLoop
			}
			ptr := int(b&^ptrMask)<<8 | int(msg[offset+1])
			if next == -1 {
				next = offset + 2
			}
			offset = ptr

		case b == 0:
			// Root label terminates the name.
			if next == -1 {
				next = offset + 1
			}
			if len(labels) == 0 {
				return ".", next, nil
			}
			return strings.Join(labels, ".") + ".", next, nil

		case b&ptrMask == 0:
			// Ordinary label: a length octet followed by that many bytes.
			start := offset + 1
			end := start + int(b)
			if end > len(msg) {
				return "", 0, errors.New("dns: label extends past end of message")
			}
			total += int(b) + 1
			if total > maxNameLen {
				return "", 0, errors.New("dns: name exceeds 255 bytes")
			}
			labels = append(labels, string(msg[start:end]))
			offset = end

		default:
			// The 0x40 and 0x80 prefixes are reserved and unused.
			return "", 0, fmt.Errorf("dns: reserved label type 0x%02x", b)
		}
	}
}
