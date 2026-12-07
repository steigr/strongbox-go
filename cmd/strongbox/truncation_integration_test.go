package main

// Integration test for Strongbox truncating AutoFill values at 8192 bytes
// (strongbox.TruncationIssueURL). It runs the CLI against a real Strongbox
// and is skipped unless STRONGBOX_INTEGRATION=1.
//
// Setup:
//
//	uv run --with pykeepass python cmd/strongbox/testdata/mkkdbx.py sbgo-truncation.kdbx
//
// Add sbgo-truncation.kdbx to Strongbox (master password strongbox-test),
// enable AutoFill for it and unlock it. Then:
//
//	STRONGBOX_INTEGRATION=1 go test ./cmd/strongbox -run Integration -v
//
// The expected behaviour depends on whether the upstream issue is still open.
// The test asks the GitHub API; set STRONGBOX_ISSUE_892=open or =closed to
// skip the request. While the issue is open, the test asserts the current
// behaviour: values over the limit come back cut, and the CLI aborts for
// broken base64. Once it is closed, it asserts that every value comes back
// complete, so a Strongbox with the fix makes the old expectations fail
// loudly instead of silently.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/steigr/strongbox-go/pkg/strongbox"
)

// payloadData, payloadBase64 and payloadText match testdata/mkkdbx.py.
func payloadData(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*7 + 3) % 256)
	}
	return b
}

func payloadBase64(n, width int) string {
	s := base64.StdEncoding.EncodeToString(payloadData(n))
	if width == 0 {
		return s
	}
	var lines []string
	for len(s) > width {
		lines = append(lines, s[:width])
		s = s[width:]
	}
	return strings.Join(append(lines, s), "\n")
}

func payloadText(n int) string {
	var b strings.Builder
	for i := 0; i < n; i += 8 {
		fmt.Fprintf(&b, "%07d|", i)
	}
	return b.String()[:n]
}

// issueState returns "open" or "closed" for the upstream truncation issue.
func issueState(t *testing.T) string {
	t.Helper()
	if s := os.Getenv("STRONGBOX_ISSUE_892"); s != "" {
		if s != "open" && s != "closed" {
			t.Fatalf("STRONGBOX_ISSUE_892=%q, want open or closed", s)
		}
		return s
	}
	api := strings.Replace(strongbox.TruncationIssueURL, "https://github.com/", "https://api.github.com/repos/", 1)
	req, err := http.NewRequest(http.MethodGet, api, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "strongbox-go-tests")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Skipf("cannot reach GitHub to check %s (set STRONGBOX_ISSUE_892=open|closed): %v", strongbox.TruncationIssueURL, err)
	}
	defer resp.Body.Close()
	var issue struct {
		State string `json:"state"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&issue) != nil || issue.State == "" {
		t.Skipf("cannot read state of %s (HTTP %d; set STRONGBOX_ISSUE_892=open|closed)", strongbox.TruncationIssueURL, resp.StatusCode)
	}
	return issue.State
}

type cliResult struct {
	stdout, stderr string
	exitCode       int
}

func runCLI(t *testing.T, bin string, args ...string) cliResult {
	t.Helper()
	cmd := exec.Command(bin, append([]string{"--unlock", "false"}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	res := cliResult{stdout: stdout.String(), stderr: stderr.String()}
	var exitErr *exec.ExitError
	switch {
	case errors.As(err, &exitErr):
		res.exitCode = exitErr.ExitCode()
	case err != nil:
		t.Fatalf("running %v: %v", args, err)
	}
	return res
}

func TestIntegrationTruncation(t *testing.T) {
	if os.Getenv("STRONGBOX_INTEGRATION") != "1" {
		t.Skip("set STRONGBOX_INTEGRATION=1 to run against a real Strongbox (see file comment)")
	}
	state := issueState(t)
	t.Logf("%s is %s", strongbox.TruncationIssueURL, state)

	bin := filepath.Join(t.TempDir(), "strongbox")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("building CLI: %v\n%s", err, out)
	}

	c, err := strongbox.NewClient()
	if err != nil {
		t.Fatal(err)
	}
	if res, err := c.Search("sbgo-trunc", 0, -1); err != nil || len(res.Results) == 0 {
		t.Skipf("test database not found in Strongbox (search error: %v); see file comment for setup", err)
	}

	type outcome int
	const (
		complete outcome = iota // full value, no diagnostics
		cutWarn                 // cut to the limit, warning on stderr
		cutAbort                // CLI aborts with the truncation error
	)
	tests := []struct {
		entry  string
		want   string
		ifOpen outcome
	}{
		{"sbgo-trunc-b64-wrapped", payloadBase64(9000, 76), cutAbort},
		{"sbgo-trunc-b64-oneline", payloadBase64(9000, 0), cutWarn},
		{"sbgo-trunc-text", payloadText(12000), cutWarn},
		{"sbgo-trunc-b64-short", payloadBase64(3000, 76), complete},
	}
	for _, tt := range tests {
		t.Run(tt.entry, func(t *testing.T) {
			expect := tt.ifOpen
			if state == "closed" {
				expect = complete
			}
			res := runCLI(t, bin, "get", tt.entry, "-f", "data")
			switch expect {
			case complete:
				if res.exitCode != 0 || res.stdout != tt.want || res.stderr != "" {
					t.Errorf("get -f: exit %d, %d of %d bytes (complete: %v), stderr %q; want the complete value",
						res.exitCode, len(res.stdout), len(tt.want), res.stdout == tt.want, res.stderr)
				}
			case cutWarn:
				if res.exitCode != 0 || res.stdout != tt.want[:strongbox.MaxFieldLength] {
					t.Errorf("get -f: exit %d, %d bytes; want exit 0 and the value cut at %d bytes",
						res.exitCode, len(res.stdout), strongbox.MaxFieldLength)
				}
				if !strings.Contains(res.stderr, "warning:") || !strings.Contains(res.stderr, strongbox.TruncationIssueURL) {
					t.Errorf("get -f: stderr %q; want a truncation warning pointing to the issue", res.stderr)
				}
			case cutAbort:
				if res.exitCode == 0 || res.stdout != "" {
					t.Errorf("get -f: exit %d, %d bytes on stdout; want an error and no output", res.exitCode, len(res.stdout))
				}
				if !strings.Contains(res.stderr, "value truncated") || !strings.Contains(res.stderr, strongbox.TruncationIssueURL) {
					t.Errorf("get -f: stderr %q; want the truncation error pointing to the issue", res.stderr)
				}
				// Showing the whole entry aborts as well.
				if res := runCLI(t, bin, "get", tt.entry, "-o", "json"); res.exitCode == 0 || !strings.Contains(res.stderr, "value truncated") {
					t.Errorf("get: exit %d, stderr %q; want the truncation error", res.exitCode, res.stderr)
				}
			}
		})
	}
}
