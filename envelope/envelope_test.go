package envelope

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func ring(t *testing.T, cur []byte, prev ...[]byte) *Keyring {
	t.Helper()
	k, err := New(cur, prev...)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSealOpenRoundTripAndFreshEachTime(t *testing.T) {
	k := ring(t, key(1))
	a, err := k.Seal([]byte("merchant-password"), "payment:tenant_a:b1")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := k.Seal([]byte("merchant-password"), "payment:tenant_a:b1")
	if a == b {
		t.Error("two seals of one value are the same text: no fresh data key or nonce")
	}
	if !IsSealed(a) || strings.Contains(a, "merchant") {
		t.Errorf("sealed text %q", a)
	}
	got, err := k.Open(a, "payment:tenant_a:b1")
	if err != nil || string(got) != "merchant-password" {
		t.Fatalf("open: %q %v", got, err)
	}
	if empty, _ := k.Seal(nil, "x"); empty == "" {
		t.Error("an empty value did not seal")
	} else if got, err := k.Open(empty, "x"); err != nil || len(got) != 0 {
		t.Errorf("empty value: %q %v", got, err)
	}
}

// A value is bound to where it was stored: another row, tenant or field does
// not open it, and an altered byte anywhere is refused.
func TestBoundToContextAndTamperRefused(t *testing.T) {
	k := ring(t, key(1))
	s, _ := k.Seal([]byte("secret"), "sms:tenant_a:b1:key")
	for _, other := range []string{"sms:tenant_b:b1:key", "sms:tenant_a:b2:key", "sms:tenant_a:b1:secret", ""} {
		if _, err := k.Open(s, other); !errors.Is(err, ErrOpen) {
			t.Errorf("opened for %q: %v", other, err)
		}
	}
	for i := len(Prefix) + 9; i < len(s); i++ {
		if s[i] == '.' {
			continue
		}
		b := []byte(s)
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
		if _, err := k.Open(string(b), "sms:tenant_a:b1:key"); err == nil {
			t.Fatalf("altered at %d still opens", i)
		}
	}
	for _, bad := range []string{"", "plain", "env1.", "env1.zz.aa.bb", Prefix + "0123456.a.b"} {
		if _, err := k.Open(bad, "x"); !errors.Is(err, ErrFormat) {
			t.Errorf("%q: %v, want ErrFormat", bad, err)
		}
	}
}

// Rotation: the new key seals, the old one still opens until re-wrapped;
// re-wrapping changes only the wrapped data key; once everything is
// re-wrapped the old key can go.
func TestRotationByRewrapping(t *testing.T) {
	old := ring(t, key(1))
	s, _ := old.Seal([]byte("secret"), "ctx")

	rotated := ring(t, key(2), key(1))
	if rotated.IsCurrent(s) {
		t.Fatal("a value under the old key reads as current")
	}
	if got, err := rotated.Open(s, "ctx"); err != nil || string(got) != "secret" {
		t.Fatalf("old value under the rotated ring: %q %v", got, err)
	}
	re, changed, err := rotated.Rewrap(s, "ctx")
	if err != nil || !changed || !rotated.IsCurrent(re) {
		t.Fatalf("rewrap: changed=%v current=%v %v", changed, rotated.IsCurrent(re), err)
	}
	if strings.Split(re, ".")[3] != strings.Split(s, ".")[3] {
		t.Error("re-wrapping re-sealed the value itself; only the data key should change")
	}
	if again, changed, err := rotated.Rewrap(re, "ctx"); err != nil || changed || again != re {
		t.Errorf("rewrap of a current value: changed=%v %v", changed, err)
	}
	if _, _, err := rotated.Rewrap(s, "other"); !errors.Is(err, ErrOpen) {
		t.Errorf("rewrap for the wrong place: %v", err)
	}

	newOnly := ring(t, key(2))
	if got, err := newOnly.Open(re, "ctx"); err != nil || string(got) != "secret" {
		t.Errorf("re-wrapped value without the old key: %q %v", got, err)
	}
	if _, err := newOnly.Open(s, "ctx"); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("un-rewrapped value without the old key: %v, want ErrUnknownKey", err)
	}
	if _, err := ring(t, key(3)).Open(re, "ctx"); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("another deployment's key: %v", err)
	}
}

func TestNilKeyringRefuses(t *testing.T) {
	var k *Keyring
	if _, err := k.Seal([]byte("x"), "c"); !errors.Is(err, ErrNoKey) {
		t.Error(err)
	}
	if _, err := k.Open("env1.x", "c"); !errors.Is(err, ErrNoKey) {
		t.Error(err)
	}
	if k.KeyID() != "" || k.IsCurrent("x") {
		t.Error("nil keyring claims a key")
	}
}

func TestFromSettingsAndParseKey(t *testing.T) {
	raw := key(7)
	for name, text := range map[string]string{
		"std":     base64.StdEncoding.EncodeToString(raw),
		"raw url": base64.RawURLEncoding.EncodeToString(raw),
		"hex":     hex.EncodeToString(raw),
		"spaces":  "  " + base64.StdEncoding.EncodeToString(raw) + "\n",
	} {
		if b, err := ParseKey(text); err != nil || !bytes.Equal(b, raw) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, bad := range []string{"short", base64.StdEncoding.EncodeToString(key(1)[:16]), strings.Repeat("z", 64)} {
		if _, err := ParseKey(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}

	if k, err := FromSettings("", ""); k != nil || err != nil {
		t.Errorf("nothing set: %v %v", k, err)
	}
	if _, err := FromSettings("", base64.StdEncoding.EncodeToString(raw)); err == nil {
		t.Error("previous keys without a current one accepted")
	}
	if _, err := FromSettings(base64.StdEncoding.EncodeToString(raw), "typo"); err == nil {
		t.Error("a malformed previous key accepted")
	}
	cur, prev := base64.StdEncoding.EncodeToString(key(2)), base64.StdEncoding.EncodeToString(key(1))
	k, err := FromSettings(cur, " "+prev+" , ")
	if err != nil {
		t.Fatal(err)
	}
	s, _ := ring(t, key(1)).Seal([]byte("v"), "c")
	if _, err := k.Open(s, "c"); err != nil {
		t.Errorf("previous key from settings does not open: %v", err)
	}
	g, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseKey(g); err != nil {
		t.Errorf("a generated key does not parse: %v", err)
	}
}
