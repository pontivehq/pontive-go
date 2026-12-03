package seal

import (
	"os"
	"testing"
	"time"
)

const secret = "test-secret-0123456789-abcdefghijklmnop"

type payload struct {
	Name string `json:"name"`
}

func TestRoundTripTamperExpiry(t *testing.T) {
	now := time.Now()
	v, err := Seal(payload{Name: "x"}, secret, time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("PRINT_SEALED") != "" {
		t.Log(v)
	}
	var out payload
	if !Unseal(v, secret, &out, now) || out.Name != "x" {
		t.Fatal("round trip")
	}
	if Unseal(v, secret+"!", &out, now) {
		t.Fatal("another secret opened it")
	}
	if Unseal(v, secret, &out, now.Add(time.Minute)) {
		t.Fatal("an expired value opened")
	}
	b := []byte(v)
	b[len(b)-30] ^= 2
	if Unseal(string(b), secret, &out, now) {
		t.Fatal("a tampered value opened")
	}
	if Unseal("eyJhbGciOiJBMjU2S1ciLCJlbmMiOiJBMjU2R0NNIn0.a.b.c.d", secret, &out, now) {
		t.Fatal("another algorithm opened")
	}
}
