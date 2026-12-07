package strongbox

import (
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
