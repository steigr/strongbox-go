// Command server serves a minimal login form on http://trunc.test:<port>/ for
// reproducing Strongbox AutoFill truncation with the official browser
// extension. trunc.test must resolve to 127.0.0.1 (see README.md).
package main

import (
	"flag"
	"log"
	"net/http"
)

const page = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>trunc.test login</title></head>
<body style="min-height: 900px">
  <form id="login" onsubmit="return false">
    <label>Username <input id="username" name="username" type="text" autocomplete="username"></label>
    <label>Password <input id="password" name="password" type="password" autocomplete="current-password"></label>
    <label>Secret <input id="secret" name="secret" type="text"></label>
    <button type="submit">Sign in</button>
  </form>
</body>
</html>
`

func main() {
	addr := flag.String("addr", "127.0.0.1:18080", "listen address")
	flag.Parse()
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(page))
	})
	log.Printf("listening on http://%s", *addr)
	log.Fatal(http.ListenAndServe(*addr, nil))
}
