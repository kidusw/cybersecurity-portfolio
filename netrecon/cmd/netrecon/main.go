// Command netrecon scans an authorized scope for open TCP ports, identifies
// services, inspects TLS, and writes JSON and HTML reports.
package main

import (
	"context"
	"net"
	"os"
	"os/signal"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, net.DefaultResolver)
	stop()
	os.Exit(code)
}
