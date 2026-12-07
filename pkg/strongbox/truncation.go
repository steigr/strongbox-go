package strongbox

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// MaxFieldLength is the length in bytes at which Strongbox truncates field
// values in AutoFill responses. A value of exactly this length was most
// likely cut off; the full value is only available in the Strongbox app.
// See TruncationIssueURL.
const MaxFieldLength = 8192

// TruncationIssueURL is the upstream Strongbox issue about AutoFill
// truncating field values at MaxFieldLength bytes.
const TruncationIssueURL = "https://github.com/strongbox-password-safe/Strongbox/issues/892"

// ErrTruncated is returned (wrapped) by CheckTruncated when a value was
// certainly truncated by Strongbox.
var ErrTruncated = errors.New("value truncated by Strongbox AutoFill")

// IsTruncated reports whether value was probably truncated by Strongbox,
// i.e. whether it is exactly MaxFieldLength bytes long.
func IsTruncated(value string) bool {
	return len(value) == MaxFieldLength
}

// CheckTruncated returns an error wrapping ErrTruncated if value is exactly
// MaxFieldLength bytes long, consists only of base64 characters (standard or
// URL alphabet, optionally padded and split into lines), and does not decode as
// padded base64. Such a value is certainly cut off, rather than merely
// suspicious as IsTruncated reports.
//
// Base64 that happens to end on a 4-character boundary at the cut still
// decodes, so a nil result for a value of MaxFieldLength bytes does not prove
// it is complete.
func CheckTruncated(value string) error {
	if !IsTruncated(value) {
		return nil
	}
	enc, data, ok := base64Candidate(value)
	if !ok {
		return nil
	}
	if _, err := enc.DecodeString(data); err != nil {
		return fmt.Errorf("%w at %d bytes: base64 value does not decode (%v)", ErrTruncated, MaxFieldLength, err)
	}
	return nil
}

// base64Candidate reports whether value is made only of base64 characters
// and line breaks. It returns value without line breaks and the encoding
// whose alphabet it uses. Spaces disqualify a value, so plain text made of
// words is not mistaken for base64.
func base64Candidate(value string) (*base64.Encoding, string, bool) {
	var b strings.Builder
	b.Grow(len(value))
	var std, url bool
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '=':
		case c == '+' || c == '/':
			std = true
		case c == '-' || c == '_':
			url = true
		case c == '\r' || c == '\n':
			continue
		default:
			return nil, "", false
		}
		b.WriteByte(c)
	}
	if b.Len() == 0 || (std && url) {
		return nil, "", false
	}
	if url {
		return base64.URLEncoding, b.String(), true
	}
	return base64.StdEncoding, b.String(), true
}

type namedValue struct{ name, value string }

// fields lists the credential's text fields. Standard fields are named as in
// the CLI (username, password, url, notes); custom fields by key.
func (c AutoFillCredential) fields() []namedValue {
	fs := []namedValue{
		{"username", c.Username},
		{"password", c.Password},
		{"url", c.URL},
		{"notes", c.Notes},
	}
	for _, f := range c.CustomFields {
		fs = append(fs, namedValue{f.Key, f.Value})
	}
	return fs
}

// TruncatedFields returns the names of the credential's fields whose values
// were probably truncated by Strongbox (see IsTruncated). Standard fields are
// named as in the CLI (username, password, url, notes); custom fields by key.
func (c AutoFillCredential) TruncatedFields() []string {
	var names []string
	for _, f := range c.fields() {
		if IsTruncated(f.value) {
			names = append(names, f.name)
		}
	}
	return names
}

// CheckTruncated applies CheckTruncated to each of the credential's fields
// and returns the first error, naming the field.
func (c AutoFillCredential) CheckTruncated() error {
	for _, f := range c.fields() {
		if err := CheckTruncated(f.value); err != nil {
			return fmt.Errorf("field '%s': %w", f.name, err)
		}
	}
	return nil
}
