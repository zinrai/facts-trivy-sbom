package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
)

const usage = "usage: facts-trivy-sbom -inventory URL -out DIR | facts-trivy-sbom -version"

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	inventoryURL := flag.String("inventory", "", "read from the facts-inventory at `URL`, such as http://127.0.0.1:8080")
	out := flag.String("out", "", "write one SBOM per host into `DIR`, which must not exist")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if flag.NArg() > 0 {
		return fmt.Errorf("unexpected arguments %q; %s", flag.Args(), usage)
	}
	if *showVersion {
		printVersion()
		return nil
	}
	if *inventoryURL == "" || *out == "" {
		return fmt.Errorf("-inventory and -out are required; %s", usage)
	}
	u, err := url.Parse(*inventoryURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("-inventory %q is not an http or https URL", *inventoryURL)
	}
	// Mkdir, not MkdirAll: a directory that exists holds an earlier run,
	// and the SBOM of a host that is gone would stay among the new ones.
	if err := os.Mkdir(*out, 0o755); err != nil {
		return err
	}
	// No timeout on the client: the packages of every host are one long
	// response.
	inv := inventory{base: strings.TrimSuffix(*inventoryURL, "/"), client: http.DefaultClient}
	return export(context.Background(), inv, *out)
}
