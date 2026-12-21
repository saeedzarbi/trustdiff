// Command trustdiff is the deterministic security gate CLI.
package main

import (
	"flag"
	"fmt"
	"os"
)

var version = "0.0.1-dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "--version", "version":
		fmt.Println("trustdiff", version)
	case "scan":
		os.Exit(scan(os.Args[2:]))
	default:
		usage()
		os.Exit(2)
	}
}

func scan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	diff := fs.String("diff", "", "path to unified diff")
	cfg := fs.String("config", ".trustdiff.yaml", "config file")
	format := fs.String("format", "md", "output format: md|json|sarif")
	offline := fs.Bool("offline", true, "run without network access")
	_ = fs.Parse(args)
	if *diff == "" {
		fmt.Fprintln(os.Stderr, "scan: --diff is required")
		return 2
	}
	fmt.Fprintf(os.Stderr, "scan not implemented yet (diff=%s config=%s format=%s offline=%t)\n", *diff, *cfg, *format, *offline)
	return 0
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: trustdiff [--version] scan --diff <file> [--config .trustdiff.yaml] [--format md|json|sarif] [--offline]")
}
