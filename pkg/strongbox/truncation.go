package strongbox

// MaxFieldLength is the length in bytes at which Strongbox truncates field
// values in AutoFill responses. A value of exactly this length was most
// likely cut off; the full value is only available in the Strongbox app.
// Reported upstream as Strongbox GitHub issue 892.
const MaxFieldLength = 8192

// IsTruncated reports whether value was probably truncated by Strongbox,
// i.e. whether it is exactly MaxFieldLength bytes long.
func IsTruncated(value string) bool {
	return len(value) == MaxFieldLength
}

// TruncatedFields returns the names of the credential's fields whose values
// were probably truncated by Strongbox (see IsTruncated). Standard fields are
// named as in the CLI (username, password, url, notes); custom fields by key.
func (c AutoFillCredential) TruncatedFields() []string {
	var names []string
	for _, f := range []struct{ name, value string }{
		{"username", c.Username},
		{"password", c.Password},
		{"url", c.URL},
		{"notes", c.Notes},
	} {
		if IsTruncated(f.value) {
			names = append(names, f.name)
		}
	}
	for _, f := range c.CustomFields {
		if IsTruncated(f.Value) {
			names = append(names, f.Key)
		}
	}
	return names
}
