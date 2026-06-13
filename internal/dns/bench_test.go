package dns

import (
	"net/netip"
	"testing"
)

// A representative response: a question plus a couple of answer records and a
// referral, the kind of message the resolver packs/unpacks on every exchange.
func benchMessage() *Message {
	return &Message{
		Header: Header{ID: 0xBEEF, Response: true, RecursionAvailable: true},
		Questions: []Question{
			{Name: "www.example.com.", Type: TypeA, Class: ClassIN},
		},
		Answers: []ResourceRecord{
			{Name: "www.example.com.", Type: TypeCNAME, Class: ClassIN, TTL: 300, Data: "example.com."},
			{Name: "example.com.", Type: TypeA, Class: ClassIN, TTL: 300, Data: netip.MustParseAddr("93.184.216.34")},
		},
		Authority: []ResourceRecord{
			{Name: "example.com.", Type: TypeNS, Class: ClassIN, TTL: 600, Data: "a.iana-servers.net."},
		},
	}
}

func BenchmarkPack(b *testing.B) {
	msg := benchMessage()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := msg.Pack(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUnpack(b *testing.B) {
	wire, err := benchMessage().Pack()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(wire)))
	for i := 0; i < b.N; i++ {
		if _, err := Unpack(wire); err != nil {
			b.Fatal(err)
		}
	}
}
