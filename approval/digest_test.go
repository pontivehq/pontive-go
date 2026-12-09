package approval

import (
	"encoding/json"
	"testing"
)

// The shared vectors of pontive-spec 51 §6.2: every Pontive SDK digests them
// to the same values.
var vectors = []struct{ arguments, canonical, digest string }{
	{`{}`, `{}`, "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"},
	{`{"path":"src/app.ts","content":"hi"}`, `{"content":"hi","path":"src/app.ts"}`, "sha256:9ce8541564051a5ff6ff293af87d70b179ba97462110a2d338ebf08aa6610ef1"},
	{`{"invoice":"INV-0042","amount":2500.0,"currency":"AUD"}`, `{"amount":2500,"currency":"AUD","invoice":"INV-0042"}`, "sha256:1051a3b271461a58566f44778b7e1ccdb4d859bafa5aae5966b1d27de8f8a414"},
	{`{"b":[3,{"z":true,"a":null}],"a":"é😀","n":-0.5,"big":1e21,"x":1.0}`, `{"a":"é😀","b":[3,{"a":null,"z":true}],"big":1e+21,"n":-0.5,"x":1}`, "sha256:0f4c60a0d1fbb61947e4c0627a9159099b794db4d109d2e40251a704037e8af0"},
	{`{"é":1,"e":2,"Z":3}`, `{"Z":3,"e":2,"é":1}`, "sha256:296eddcfab96cda8a8310adbc82430c08592083c6fcc7f74873df6ce62b35e2f"},
}

func TestDigestVectors(t *testing.T) {
	for _, v := range vectors {
		canonical, err := Canonicalize([]byte(v.arguments))
		if err != nil || string(canonical) != v.canonical {
			t.Errorf("Canonicalize(%s) = %s, %v; want %s", v.arguments, canonical, err, v.canonical)
		}
		if d, err := DigestJSON([]byte(v.arguments)); err != nil || d != v.digest {
			t.Errorf("DigestJSON(%s) = %s, %v; want %s", v.arguments, d, err, v.digest)
		}
		// Through Go values: the same digest.
		var value any
		if err := json.Unmarshal([]byte(v.arguments), &value); err != nil {
			t.Fatal(err)
		}
		if d, err := Digest(value); err != nil || d != v.digest {
			t.Errorf("Digest(%s) = %s, %v; want %s", v.arguments, d, err, v.digest)
		}
	}

	type payment struct {
		Invoice  string  `json:"invoice"`
		Amount   float64 `json:"amount"`
		Currency string  `json:"currency"`
	}
	if d, _ := Digest(payment{Invoice: "INV-0042", Amount: 2500, Currency: "AUD"}); d != vectors[2].digest {
		t.Errorf("a struct: %s", d)
	}
}

func TestCanonicalize(t *testing.T) {
	for in, want := range map[string]string{
		"[ 1 , 2.50 , -0 , 0.000001 , 1e-7 , 123456789012345678901234 , 1E3 ]\n": `[1,2.5,0,0.000001,1e-7,1.2345678901234569e+23,1000]`,
		`"a\"b\\c\u0001\n\té </>"`:                                               "\"a\\\"b\\\\c\\u0001\\n\\té </>\"",
		`{"€":1,"😀":2,"דּ":3}`:                                                    "{\"€\":1,\"\U0001F600\":2,\"דּ\":3}",
		`["\u00e9\ud83d\ude00\u0041"]`:                                           "[\"\u00e9\U0001F600A\"]",
		`[true,false,null,{}]`:                                                   `[true,false,null,{}]`,
		`{"a":{"c":1,"b":[{"y":1,"x":2}]}}`:                                      `{"a":{"b":[{"x":2,"y":1}],"c":1}}`,
	} {
		got, err := Canonicalize([]byte(in))
		if err != nil || string(got) != want {
			t.Errorf("Canonicalize(%s) = %s, %v; want %s", in, got, err, want)
		}
	}

	for _, bad := range []string{`{"a":1,"a":2}`, `{"a":1} {}`, `[1,`, `1e400`, ``} {
		if _, err := Canonicalize([]byte(bad)); err == nil {
			t.Errorf("Canonicalize(%q) accepted", bad)
		}
	}
}
