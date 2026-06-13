package dns

import (
	"net/netip"
	"testing"
)

func TestNamesRoundTrip(t *testing.T) {
	cases := []string{"", ".", "example.com.", "a.b.c.example.com.", "WWW.Example.COM."}
	for _, name := range cases {
		encoded, err := encodeName(nil, name)
		if err != nil {
			t.Fatalf("encodeName(%q): %v", name, err)
		}
		got, n, err := decodeName(encoded, 0)
		if err != nil {
			t.Fatalf("decodeName(%q): %v", name, err)
		}
		if n != len(encoded) {
			t.Errorf("decodeName(%q) consumed %d bytes, want %d", name, n, len(encoded))
		}
		// "" and "." both mean root and decode back to ".".
		want := name
		if want == "" {
			want = "."
		}
		if got != want {
			t.Errorf("decodeName round-trip: got %q want %q", got, want)
		}
	}
}

func TestDecodeNameRejectsPointerLoop(t *testing.T) {
	// A pointer at offset 0 that points back to offset 0 is an infinite loop.
	msg := []byte{0xC0, 0x00}
	if _, _, err := decodeName(msg, 0); err == nil {
		t.Fatal("expected error on self-referential compression pointer")
	}
}

func TestDecodeNameFollowsPointer(t *testing.T) {
	// Build "example.com." at offset 0, then a name "www" + pointer-to-0.
	base, _ := encodeName(nil, "example.com.")
	msg := append([]byte(nil), base...)
	ptrAt := len(msg)
	msg = append(msg, 3, 'w', 'w', 'w', ptrMask, 0x00) // "www" then pointer to offset 0

	got, _, err := decodeName(msg, ptrAt)
	if err != nil {
		t.Fatalf("decodeName: %v", err)
	}
	if got != "www.example.com." {
		t.Errorf("got %q want %q", got, "www.example.com.")
	}
}

func TestMessageRoundTrip(t *testing.T) {
	in := &Message{
		Header: Header{ID: 0x1234, Response: true, RecursionAvailable: true, RCode: RCodeNoError},
		Questions: []Question{
			{Name: "example.com.", Type: TypeA, Class: ClassIN},
		},
		Answers: []ResourceRecord{
			{Name: "example.com.", Type: TypeA, Class: ClassIN, TTL: 300, Data: netip.MustParseAddr("93.184.216.34")},
			{Name: "example.com.", Type: TypeAAAA, Class: ClassIN, TTL: 300, Data: netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946")},
		},
		Authority: []ResourceRecord{
			{Name: "example.com.", Type: TypeNS, Class: ClassIN, TTL: 600, Data: "ns1.example.com."},
		},
	}

	wire, err := in.Pack()
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	out, err := Unpack(wire)
	if err != nil {
		t.Fatalf("Unpack: %v", err)
	}

	if out.Header.ID != in.Header.ID || !out.Header.Response {
		t.Errorf("header mismatch: %+v", out.Header)
	}
	if len(out.Answers) != 2 {
		t.Fatalf("got %d answers, want 2", len(out.Answers))
	}
	if got := out.Answers[0].Data.(netip.Addr); got.String() != "93.184.216.34" {
		t.Errorf("A record = %v", got)
	}
	if got := out.Answers[1].Data.(netip.Addr); got.String() != "2606:2800:220:1:248:1893:25c8:1946" {
		t.Errorf("AAAA record = %v", got)
	}
	if got := out.Authority[0].Data.(string); got != "ns1.example.com." {
		t.Errorf("NS record = %v", got)
	}
}

func TestUnpackRejectsShortMessage(t *testing.T) {
	if _, err := Unpack([]byte{0x00, 0x01}); err == nil {
		t.Fatal("expected error unpacking a too-short message")
	}
}

func TestSOARoundTrip(t *testing.T) {
	in := &Message{
		Header: Header{ID: 1},
		Authority: []ResourceRecord{{
			Name: "example.com.", Type: TypeSOA, Class: ClassIN, TTL: 3600,
			Data: SOA{MName: "ns.example.com.", RName: "hostmaster.example.com.", Serial: 42, Minimum: 900},
		}},
	}
	wire, err := in.Pack()
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	out, err := Unpack(wire)
	if err != nil {
		t.Fatalf("Unpack: %v", err)
	}
	soa := out.Authority[0].Data.(SOA)
	if soa.MName != "ns.example.com." || soa.Serial != 42 || soa.Minimum != 900 {
		t.Errorf("SOA mismatch: %+v", soa)
	}
}
