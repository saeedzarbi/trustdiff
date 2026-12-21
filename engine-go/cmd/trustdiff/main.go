// Command trustdiff is the deterministic security gate CLI.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/saeedzarbi/trustdiff/engine-go/internal/config"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/gate"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/reporter"
	"github.com/saeedzarbi/trustdiff/engine-go/internal/scan"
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
		os.Exit(runScan(os.Args[2:]))
	default:
		usage()
		os.Exit(2)
	}
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	diff := fs.String("diff", "", "path to unified diff")
	cfgPath := fs.String("config", ".trustdiff.yaml", "config file")
	format := fs.String("format", "md", "output format: md|json|sarif")
	offline := fs.Bool("offline", true, "run without network access")
	useAgent := fs.Bool("agent", false, "run Python enrichment and triage pipeline")
	_ = fs.Parse(args)
	if *diff == "" {
		fmt.Fprintln(os.Stderr, "scan: --diff is required")
		return 2
	}

	var cfg *config.Config
	if _, err := os.Stat(*cfgPath); err == nil {
		cfg, err = config.Load(*cfgPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "config:", err)
			return 2
		}
		if err := cfg.Validate(); err != nil {
			fmt.Fprintln(os.Stderr, "config:", err)
			return 2
		}
		if cfg.Agent.Enabled {
			*useAgent = true
		}
	}

	res, err := scan.Run(*diff, scan.Options{
		ToolVersion: version,
		Offline:     *offline,
		Config:      cfg,
		UseAgent:    *useAgent,
		DiffPath:    *diff,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "scan:", err)
		if errors.Is(err, scan.ErrPolicyExit) {
			return 2
		}
		return 2
	}

	switch *format {
	case "md":
		fmt.Print(reporter.Markdown(res.Graph, res.Gate, res.Notes))
	case "json":
		data, err := reporter.JSONGraph(res.Graph)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		fmt.Println(string(data))
	case "sarif":
		data, err := reporter.SARIF(res.Graph, version)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		fmt.Println(string(data))
	default:
		fmt.Fprintf(os.Stderr, "unknown format %q\n", *format)
		return 2
	}
	return gate.ExitCode(res.Gate)
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: trustdiff [--version] scan --diff <file> [--config .trustdiff.yaml] [--format md|json|sarif] [--offline] [--agent]")
}
