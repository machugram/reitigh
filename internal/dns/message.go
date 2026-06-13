package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// headerLen is the fixed size of a DNS message header in bytes.
const headerLen = 12

// Header is the 12-byte fixed preamble of every DNS message (RFC 1035 §4.1.1).
type Header struct {
	ID uint16 // Identifier copied from query to response

	// Flags, unpacked from the second 16-bit word.
	Response           bool   // QR: false=query, true=response
	OpCode             OpCode // kind of query
	Authoritative      bool   // AA: answer is from an authoritative server
	Truncated          bool   // TC: message was truncated, retry over TCP
	RecursionDesired   bool   // RD: client wants the server to recurse
	RecursionAvailable bool   // RA: server supports recursion
	RCode              RCode  // result code

	QDCount uint16 // number of questions
	ANCount uint16 // number of answer records
	NSCount uint16 // number of authority records
	ARCount uint16 // number of additional records
}

// Question is a single entry in the question section.
type Question struct {
	Name  string
	Type  Type
	Class Class
}

// ResourceRecord is a single answer, authority, or additional record.
type ResourceRecord struct {
	Name  string
	Type  Type
	Class Class
	TTL   uint32

	// Data holds the decoded RDATA in a type-specific form:
	//   A/AAAA -> netip.Addr
	//   NS/CNAME/PTR -> string (a domain name)
	//   SOA -> SOA
	//   other -> []byte (raw RDATA)
	Data any
}

// SOA holds the parsed fields of a Start Of Authority record. Its Minimum field
// doubles as the negative-caching TTL for the zone (RFC 2308).
type SOA struct {
	MName   string
	RName   string
	Serial  uint32
	Refresh uint32
	Retry   uint32
	Expire  uint32
	Minimum uint32
}

// Message is a complete, decoded DNS message.
type Message struct {
	Header     Header
	Questions  []Question
	Answers    []ResourceRecord
	Authority  []ResourceRecord
	Additional []ResourceRecord
}

// NewQuery builds a standard recursive-style query for a single name/type. The
// RecursionDesired bit is set by the caller depending on whether they are
// talking to a recursive forwarder or an authoritative server.
func NewQuery(id uint16, name string, qtype Type, recursionDesired bool) *Message {
	return &Message{
		Header: Header{
			ID:               id,
			OpCode:           OpQuery,
			RecursionDesired: recursionDesired,
			QDCount:          1,
		},
		Questions: []Question{{Name: name, Type: qtype, Class: ClassIN}},
	}
}

// Pack serialises the message into DNS wire format.
func (m *Message) Pack() ([]byte, error) {
	// Keep the section counts in the header honest with the slices.
	m.Header.QDCount = uint16(len(m.Questions))
	m.Header.ANCount = uint16(len(m.Answers))
	m.Header.NSCount = uint16(len(m.Authority))
	m.Header.ARCount = uint16(len(m.Additional))

	buf := make([]byte, headerLen, 512)
	m.Header.pack(buf)

	var err error
	for _, q := range m.Questions {
		if buf, err = encodeName(buf, q.Name); err != nil {
			return nil, err
		}
		buf = binary.BigEndian.AppendUint16(buf, uint16(q.Type))
		buf = binary.BigEndian.AppendUint16(buf, uint16(q.Class))
	}
	for _, section := range [][]ResourceRecord{m.Answers, m.Authority, m.Additional} {
		for i := range section {
			if buf, err = packRR(buf, &section[i]); err != nil {
				return nil, err
			}
		}
	}
	return buf, nil
}

// Unpack parses a DNS message from its wire format.
func Unpack(msg []byte) (*Message, error) {
	if len(msg) < headerLen {
		return nil, fmt.Errorf("dns: message too short (%d bytes)", len(msg))
	}
	m := &Message{}
	m.Header.unpack(msg)

	offset := headerLen
	var err error

	m.Questions = make([]Question, 0, m.Header.QDCount)
	for i := 0; i < int(m.Header.QDCount); i++ {
		var q Question
		if q, offset, err = unpackQuestion(msg, offset); err != nil {
			return nil, err
		}
		m.Questions = append(m.Questions, q)
	}

	if m.Answers, offset, err = unpackRRs(msg, offset, int(m.Header.ANCount)); err != nil {
		return nil, err
	}
	if m.Authority, offset, err = unpackRRs(msg, offset, int(m.Header.NSCount)); err != nil {
		return nil, err
	}
	if m.Additional, offset, err = unpackRRs(msg, offset, int(m.Header.ARCount)); err != nil {
		return nil, err
	}
	return m, nil
}

// --- header packing -------------------------------------------------------

func (h *Header) pack(buf []byte) {
	binary.BigEndian.PutUint16(buf[0:2], h.ID)

	var flags uint16
	if h.Response {
		flags |= 1 << 15
	}
	flags |= uint16(h.OpCode&0xF) << 11
	if h.Authoritative {
		flags |= 1 << 10
	}
	if h.Truncated {
		flags |= 1 << 9
	}
	if h.RecursionDesired {
		flags |= 1 << 8
	}
	if h.RecursionAvailable {
		flags |= 1 << 7
	}
	flags |= uint16(h.RCode & 0xF)
	binary.BigEndian.PutUint16(buf[2:4], flags)

	binary.BigEndian.PutUint16(buf[4:6], h.QDCount)
	binary.BigEndian.PutUint16(buf[6:8], h.ANCount)
	binary.BigEndian.PutUint16(buf[8:10], h.NSCount)
	binary.BigEndian.PutUint16(buf[10:12], h.ARCount)
}

func (h *Header) unpack(msg []byte) {
	h.ID = binary.BigEndian.Uint16(msg[0:2])
	flags := binary.BigEndian.Uint16(msg[2:4])

	h.Response = flags&(1<<15) != 0
	h.OpCode = OpCode((flags >> 11) & 0xF)
	h.Authoritative = flags&(1<<10) != 0
	h.Truncated = flags&(1<<9) != 0
	h.RecursionDesired = flags&(1<<8) != 0
	h.RecursionAvailable = flags&(1<<7) != 0
	h.RCode = RCode(flags & 0xF)

	h.QDCount = binary.BigEndian.Uint16(msg[4:6])
	h.ANCount = binary.BigEndian.Uint16(msg[6:8])
	h.NSCount = binary.BigEndian.Uint16(msg[8:10])
	h.ARCount = binary.BigEndian.Uint16(msg[10:12])
}

// --- question / RR (de)serialisation --------------------------------------

func unpackQuestion(msg []byte, offset int) (Question, int, error) {
	name, offset, err := decodeName(msg, offset)
	if err != nil {
		return Question{}, 0, err
	}
	if offset+4 > len(msg) {
		return Question{}, 0, errors.New("dns: truncated question")
	}
	q := Question{
		Name:  name,
		Type:  Type(binary.BigEndian.Uint16(msg[offset : offset+2])),
		Class: Class(binary.BigEndian.Uint16(msg[offset+2 : offset+4])),
	}
	return q, offset + 4, nil
}

func unpackRRs(msg []byte, offset, count int) ([]ResourceRecord, int, error) {
	rrs := make([]ResourceRecord, 0, count)
	for i := 0; i < count; i++ {
		var rr ResourceRecord
		var err error
		if rr, offset, err = unpackRR(msg, offset); err != nil {
			return nil, 0, err
		}
		rrs = append(rrs, rr)
	}
	return rrs, offset, nil
}

func unpackRR(msg []byte, offset int) (ResourceRecord, int, error) {
	name, offset, err := decodeName(msg, offset)
	if err != nil {
		return ResourceRecord{}, 0, err
	}
	if offset+10 > len(msg) {
		return ResourceRecord{}, 0, errors.New("dns: truncated resource record header")
	}
	rr := ResourceRecord{
		Name:  name,
		Type:  Type(binary.BigEndian.Uint16(msg[offset : offset+2])),
		Class: Class(binary.BigEndian.Uint16(msg[offset+2 : offset+4])),
		TTL:   binary.BigEndian.Uint32(msg[offset+4 : offset+8]),
	}
	rdLength := int(binary.BigEndian.Uint16(msg[offset+8 : offset+10]))
	offset += 10
	if offset+rdLength > len(msg) {
		return ResourceRecord{}, 0, errors.New("dns: RDATA extends past end of message")
	}
	rdata := msg[offset : offset+rdLength]

	// RDATA parsing must use the full message (not just the rdata slice) because
	// names inside RDATA may use compression pointers back into the message.
	rr.Data, err = decodeRDATA(msg, offset, rdLength, rr.Type, rdata)
	if err != nil {
		return ResourceRecord{}, 0, err
	}
	return rr, offset + rdLength, nil
}

func decodeRDATA(msg []byte, offset, rdLength int, t Type, rdata []byte) (any, error) {
	switch t {
	case TypeA:
		if rdLength != 4 {
			return nil, fmt.Errorf("dns: A record with %d-byte RDATA", rdLength)
		}
		return netip.AddrFrom4([4]byte(rdata)), nil
	case TypeAAAA:
		if rdLength != 16 {
			return nil, fmt.Errorf("dns: AAAA record with %d-byte RDATA", rdLength)
		}
		return netip.AddrFrom16([16]byte(rdata)), nil
	case TypeNS, TypeCNAME, TypePTR:
		name, _, err := decodeName(msg, offset)
		return name, err
	case TypeSOA:
		return decodeSOA(msg, offset)
	default:
		// Preserve unknown RDATA verbatim so callers can still inspect it.
		return append([]byte(nil), rdata...), nil
	}
}

func decodeSOA(msg []byte, offset int) (SOA, error) {
	var soa SOA
	var err error
	if soa.MName, offset, err = decodeName(msg, offset); err != nil {
		return SOA{}, err
	}
	if soa.RName, offset, err = decodeName(msg, offset); err != nil {
		return SOA{}, err
	}
	if offset+20 > len(msg) {
		return SOA{}, errors.New("dns: truncated SOA record")
	}
	soa.Serial = binary.BigEndian.Uint32(msg[offset : offset+4])
	soa.Refresh = binary.BigEndian.Uint32(msg[offset+4 : offset+8])
	soa.Retry = binary.BigEndian.Uint32(msg[offset+8 : offset+12])
	soa.Expire = binary.BigEndian.Uint32(msg[offset+12 : offset+16])
	soa.Minimum = binary.BigEndian.Uint32(msg[offset+16 : offset+20])
	return soa, nil
}

func packRR(buf []byte, rr *ResourceRecord) ([]byte, error) {
	var err error
	if buf, err = encodeName(buf, rr.Name); err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint16(buf, uint16(rr.Type))
	buf = binary.BigEndian.AppendUint16(buf, uint16(rr.Class))
	buf = binary.BigEndian.AppendUint32(buf, rr.TTL)

	// Encode RDATA into a scratch buffer first so we know its length.
	rdata, err := encodeRDATA(rr)
	if err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(rdata)))
	return append(buf, rdata...), nil
}

func encodeRDATA(rr *ResourceRecord) ([]byte, error) {
	switch v := rr.Data.(type) {
	case netip.Addr:
		return v.AsSlice(), nil
	case string:
		return encodeName(nil, v)
	case SOA:
		buf, err := encodeName(nil, v.MName)
		if err != nil {
			return nil, err
		}
		if buf, err = encodeName(buf, v.RName); err != nil {
			return nil, err
		}
		buf = binary.BigEndian.AppendUint32(buf, v.Serial)
		buf = binary.BigEndian.AppendUint32(buf, v.Refresh)
		buf = binary.BigEndian.AppendUint32(buf, v.Retry)
		buf = binary.BigEndian.AppendUint32(buf, v.Expire)
		buf = binary.BigEndian.AppendUint32(buf, v.Minimum)
		return buf, nil
	case []byte:
		return v, nil
	case nil:
		return nil, nil
	default:
		return nil, fmt.Errorf("dns: cannot encode RDATA of type %T", rr.Data)
	}
}

// String renders the message in a dig-like form, useful for logs and tests.
func (m *Message) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, ";; ->>HEADER<<- opcode: %d, rcode: %s, id: %d\n",
		m.Header.OpCode, m.Header.RCode, m.Header.ID)
	fmt.Fprintf(&b, ";; flags:")
	if m.Header.Response {
		b.WriteString(" qr")
	}
	if m.Header.Authoritative {
		b.WriteString(" aa")
	}
	if m.Header.RecursionDesired {
		b.WriteString(" rd")
	}
	if m.Header.RecursionAvailable {
		b.WriteString(" ra")
	}
	b.WriteString("\n")
	for _, q := range m.Questions {
		fmt.Fprintf(&b, ";%s\t\t%s\t%s\n", q.Name, q.Class, q.Type)
	}
	for _, rr := range m.Answers {
		fmt.Fprintf(&b, "%s\t%d\t%s\t%s\t%v\n", rr.Name, rr.TTL, rr.Class, rr.Type, rr.Data)
	}
	return b.String()
}
