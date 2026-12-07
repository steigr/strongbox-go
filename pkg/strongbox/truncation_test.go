package strongbox

import (
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestTruncatedFields(t *testing.T) {
	full := strings.Repeat("x", MaxFieldLength)
	c := AutoFillCredential{
		Username: "user",
		Password: full,
		Notes:    full[:MaxFieldLength-1],
		CustomFields: []CustomField{
			{Key: "short", Value: "v"},
			{Key: "cert", Value: full},
		},
	}
	got := c.TruncatedFields()
	want := []string{"password", "cert"}
	if !slices.Equal(got, want) {
		t.Fatalf("TruncatedFields() = %v, want %v", got, want)
	}
	if (AutoFillCredential{}).TruncatedFields() != nil {
		t.Fatal("empty credential should have no truncated fields")
	}
}

// wrap splits s into lines of n characters, as PEM and base64(1) do.
func wrap(s string, n int) string {
	var b strings.Builder
	for len(s) > n {
		b.WriteString(s[:n] + "\n")
		s = s[n:]
	}
	b.WriteString(s)
	return b.String()
}

func TestCheckTruncated(t *testing.T) {
	raw := make([]byte, 3*MaxFieldLength)
	for i := range raw {
		raw[i] = byte(i * 7)
	}
	std := base64.StdEncoding.EncodeToString(raw)
	url := base64.URLEncoding.EncodeToString(raw)

	tests := []struct {
		name      string
		value     string
		truncated bool
	}{
		{"wrapped base64 cut at the limit", wrap(std, 76)[:MaxFieldLength], true},
		{"wrapped URL-safe base64 cut at the limit", wrap(url, 64)[:MaxFieldLength], true},
		{"CRLF-wrapped base64 cut at the limit", strings.ReplaceAll(wrap(std, 76), "\n", "\r\n")[:MaxFieldLength], true},
		// Cut on a 4-character boundary: still valid base64, cannot be detected.
		{"unwrapped base64 cut at the limit", std[:MaxFieldLength], false},
		{"complete base64 of exactly the limit", base64.StdEncoding.EncodeToString(raw[:MaxFieldLength/4*3]), false},
		{"broken base64 shorter than the limit", wrap(std, 76)[:MaxFieldLength-1], false},
		{"text at the limit", strings.Repeat("0000000|", MaxFieldLength/8), false},
		{"words at the limit", strings.Repeat("abc ", MaxFieldLength/4), false},
		{"mixed alphabets at the limit", strings.Repeat("a+b-", MaxFieldLength/4), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.value != "" && len(tt.value) != MaxFieldLength && tt.truncated {
				t.Fatalf("test value is %d bytes, want %d", len(tt.value), MaxFieldLength)
			}
			err := CheckTruncated(tt.value)
			if got := errors.Is(err, ErrTruncated); got != tt.truncated {
				t.Fatalf("CheckTruncated() = %v, want truncated %v", err, tt.truncated)
			}
		})
	}
}

func TestCredentialCheckTruncated(t *testing.T) {
	raw := make([]byte, MaxFieldLength)
	cut := wrap(base64.StdEncoding.EncodeToString(raw), 76)[:MaxFieldLength]
	c := AutoFillCredential{
		Password:     "pw",
		CustomFields: []CustomField{{Key: "ok", Value: "v"}, {Key: "cert", Value: cut}},
	}
	err := c.CheckTruncated()
	if !errors.Is(err, ErrTruncated) || !strings.Contains(err.Error(), "'cert'") {
		t.Fatalf("CheckTruncated() = %v, want ErrTruncated naming 'cert'", err)
	}
	if err := (AutoFillCredential{Password: "pw"}).CheckTruncated(); err != nil {
		t.Fatalf("CheckTruncated() = %v, want nil", err)
	}
}
