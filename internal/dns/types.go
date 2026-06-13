// Package dns implements a minimal, dependency-free encoder/decoder for the
// DNS wire format as described in RFC 1035 (and the EDNS0 extension, RFC 6891).
//
// The goal of this package is clarity over completeness: it supports the record
// types a recursive resolver needs to walk the delegation tree (A, AAAA, NS,
// CNAME, SOA, and a few others) while keeping the parsing logic auditable.
package dns

import "fmt"

// Type identifies the kind of resource record (RR) in a DNS message.
// See https://www.iana.org/assignments/dns-parameters for the full registry.
type Type uint16

const (
	TypeA     Type = 1   // IPv4 host address
	TypeNS    Type = 2   // Authoritative name server
	TypeCNAME Type = 5   // Canonical name for an alias
	TypeSOA   Type = 6   // Start of a zone of authority
	TypePTR   Type = 12  // Domain name pointer (reverse lookups)
	TypeMX    Type = 15  // Mail exchange
	TypeTXT   Type = 16  // Text strings
	TypeAAAA  Type = 28  // IPv6 host address
	TypeSRV   Type = 33  // Service locator
	TypeOPT   Type = 41  // EDNS0 pseudo-record (RFC 6891)
	TypeANY   Type = 255 // A request for all records (QTYPE only)
)

func (t Type) String() string {
	switch t {
	case TypeA:
		return "A"
	case TypeNS:
		return "NS"
	case TypeCNAME:
		return "CNAME"
	case TypeSOA:
		return "SOA"
	case TypePTR:
		return "PTR"
	case TypeMX:
		return "MX"
	case TypeTXT:
		return "TXT"
	case TypeAAAA:
		return "AAAA"
	case TypeSRV:
		return "SRV"
	case TypeOPT:
		return "OPT"
	case TypeANY:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE%d", uint16(t))
	}
}

// Class identifies the protocol family of a record. In practice everything is
// ClassIN (the Internet class); the others survive only for historical reasons.
type Class uint16

const (
	ClassIN Class = 1 // Internet
)

func (c Class) String() string {
	if c == ClassIN {
		return "IN"
	}
	return fmt.Sprintf("CLASS%d", uint16(c))
}

// RCode is the 4-bit response code carried in the DNS header, indicating the
// outcome of a query.
type RCode uint8

const (
	RCodeNoError  RCode = 0 // No error
	RCodeFormErr  RCode = 1 // Format error — the server could not interpret the query
	RCodeServFail RCode = 2 // Server failure
	RCodeNXDomain RCode = 3 // Non-existent domain
	RCodeNotImpl  RCode = 4 // Not implemented
	RCodeRefused  RCode = 5 // Query refused (often policy)
)

func (r RCode) String() string {
	switch r {
	case RCodeNoError:
		return "NOERROR"
	case RCodeFormErr:
		return "FORMERR"
	case RCodeServFail:
		return "SERVFAIL"
	case RCodeNXDomain:
		return "NXDOMAIN"
	case RCodeNotImpl:
		return "NOTIMP"
	case RCodeRefused:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE%d", uint8(r))
	}
}

// OpCode identifies the kind of query. Standard queries (OpQuery) are the only
// kind a resolver issues.
type OpCode uint8

const (
	OpQuery  OpCode = 0
	OpIQuery OpCode = 1
	OpStatus OpCode = 2
)
