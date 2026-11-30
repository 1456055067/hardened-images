// Smoke test for the `minimal` image. Built twice: CGO_ENABLED=0 (static,
// pure-Go resolvers) and CGO_ENABLED=1 (links glibc, uses NSS).
package main

import (
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"os/user"
	"time"
)

func must(ok bool, msg string, args ...any) {
	if !ok {
		fmt.Fprintf(os.Stderr, "check-go: FAIL: "+msg+"\n", args...)
		os.Exit(1)
	}
}

func main() {
	pool, err := x509.SystemCertPool()
	must(err == nil, "system cert pool: %v", err)
	n := len(pool.Subjects()) //nolint:staticcheck // fine for a count
	must(n > 50, "only %d system CA certificates", n)

	loc, err := time.LoadLocation("America/New_York")
	must(err == nil, "tzdata: %v", err)

	u, err := user.Current()
	must(err == nil, "user lookup: %v", err)
	must(u.Username == "nonroot", "running as %q, want nonroot", u.Username)

	port, err := net.LookupPort("tcp", "https")
	must(err == nil && port == 443, "/etc/services lookup: %d %v", port, err)

	_, err = os.Stat("/bin/sh")
	must(os.IsNotExist(err), "/bin/sh exists in the minimal image")

	fmt.Printf("check-go: ok (%d CA certs, tz %s, user %s, https=%d)\n", n, loc, u.Username, port)
}
