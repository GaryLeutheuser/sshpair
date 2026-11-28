package pake

import "testing"

func run(t *testing.T, hostCode, joinerCode string) error {
	t.Helper()
	msgA, ini, err := Start(hostCode, "hfp", "jfp")
	if err != nil {
		t.Fatal(err)
	}
	msgB, jmac, verify, err := Respond(joinerCode, "hfp", "jfp", msgA)
	if err != nil {
		t.Fatal(err)
	}
	hmac, err := ini.Finish(msgB, jmac)
	if err != nil {
		return err
	}
	return verify(hmac)
}

func TestMatchingCodes(t *testing.T) {
	if err := run(t, "123456", "123456"); err != nil {
		t.Fatalf("matching codes failed: %v", err)
	}
}

func TestWrongCode(t *testing.T) {
	if err := run(t, "123456", "654321"); err != ErrBadCode {
		t.Fatalf("got %v, want ErrBadCode", err)
	}
}

func TestBoundToFingerprints(t *testing.T) {
	msgA, ini, _ := Start("123456", "hfp", "jfp")
	msgB, jmac, _, err := Respond("123456", "hfp", "someone-else", msgA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ini.Finish(msgB, jmac); err != ErrBadCode {
		t.Fatalf("relayed handshake accepted: %v", err)
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{"123 456": "123456", " 123-456\n": "123456"} {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q", in, got)
		}
	}
	if Valid("12345") || Valid("12a456") || !Valid("000123") {
		t.Error("Valid wrong")
	}
}
