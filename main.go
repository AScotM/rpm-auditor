// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {
	os.Exit(execute())
}

func execute() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, os.Args[1:], os.Stdout, os.Stderr, ExecRunner{}, time.Now)
}

func parseOptions(args []string, out, errOut io.Writer) (Options, bool, error) {
	var o Options
	flags := flag.NewFlagSet("rpm-auditor", flag.ContinueOnError)
	flags.SetOutput(errOut)
	flags.StringVar(&o.Format, "format", "text", "text, json, csv, ndjson")
	flags.StringVar(&o.Output, "output", "", "atomic private report file (default stdout)")
	flags.StringVar(&o.PackageFilter, "package", "", "display package name substring")
	flags.StringVar(&o.VendorFilter, "vendor", "", "display vendor substring")
	flags.StringVar(&o.CategoryFilter, "category", "", "display category substring")
	flags.StringVar(&o.LevelFilter, "level", "", "display finding level: info, warning, error")
	flags.StringVar(&o.RepoDir, "repo-dir", "/etc/yum.repos.d", "directory of declared repository configurations")
	flags.StringVar(&o.DNFLog, "dnf-log", "", "specific local DNF log (default auto)")
	flags.StringVar(&o.HistorySource, "history-source", "auto", "auto, dnf5, or log")
	flags.DurationVar(&o.Timeout, "timeout", 45*time.Second, "collection timeout (also applies to external commands)")
	flags.IntVar(&o.MaxTransactions, "max-transactions", 100, "maximum retained package transaction records")
	flags.IntVar(&o.HistoryDepth, "history-depth", 10, "maximum recent DNF5 transaction IDs to inspect")
	flags.IntVar(&o.MaxFindings, "max-findings", 1000, "maximum retained findings and verification records")
	flags.BoolVar(&o.Verify, "verify", false, "run rpm -Va --noscripts (may take time)")
	flags.BoolVar(&o.CheckUpdates, "check-updates", false, "check for updates and refresh metadata (no installation)")
	flags.BoolVar(&o.DNFHistory, "dnf-history", false, "request available DNF history summary")
	flags.BoolVar(&o.IncludePackages, "packages", true, "include package inventory and package audit")
	flags.BoolVar(&o.IncludeRepos, "repos", true, "include declared repository inventory")
	flags.BoolVar(&o.IncludeTransactions, "transactions", true, "include recent DNF package transaction records")
	flags.BoolVar(&o.Quiet, "quiet", false, "suppress collection diagnostics on stderr")
	flags.BoolVar(&o.Strict, "strict", false, "exit 1 for any warning, independent of filters/caps")
	flags.BoolVar(&o.Diagnostics, "diagnostics", false, "include bounded raw command previews (may expose local metadata)")
	flags.StringVar(&o.Compare, "compare", "", "compare complete inventory against a saved baseline")
	flags.StringVar(&o.SaveBaseline, "save-baseline", "", "save the complete inventory as a versioned JSON baseline")
	showVersion := false
	flags.BoolVar(&showVersion, "version", false, "print version")
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "RPM Auditor "+version+" — read-only RPM inventory and drift analysis")
		fmt.Fprintln(flags.Output(), "Usage: rpm-auditor [options]")
		flags.PrintDefaults()
	}
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			flags.SetOutput(out)
			flags.Usage()
			return o, true, nil
		}
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return o, true, nil
		}
		return o, false, err
	}
	if flags.NArg() != 0 {
		return o, false, fmt.Errorf("unexpected positional argument %q", flags.Arg(0))
	}
	if showVersion {
		fmt.Fprintln(out, "rpm-auditor "+version)
		return o, true, nil
	}
	o.Format = strings.ToLower(o.Format)
	o.LevelFilter = strings.ToLower(o.LevelFilter)
	if err := validateOptions(o); err != nil {
		return o, false, err
	}
	return o, false, nil
}

func validateOptions(o Options) error {
	switch o.Format {
	case "text", "json", "csv", "ndjson":
	default:
		return fmt.Errorf("unsupported output format")
	}
	switch o.LevelFilter {
	case "", "info", "warning", "error":
	default:
		return fmt.Errorf("level must be info, warning, or error")
	}
	switch o.HistorySource {
	case "auto", "dnf5", "log":
	default:
		return fmt.Errorf("history-source must be auto, dnf5, or log")
	}
	if o.HistorySource == "dnf5" && o.DNFLog != "" {
		return fmt.Errorf("--dnf-log cannot be combined with --history-source=dnf5")
	}
	if o.Timeout <= 0 || o.MaxFindings < 0 || o.MaxFindings > 100000 ||
		o.MaxTransactions < 0 || o.MaxTransactions > 100000 ||
		o.HistoryDepth < 1 || o.HistoryDepth > 1000 {
		return fmt.Errorf("invalid numeric option (caps: 0..100000; history depth: 1..1000; timeout > 0)")
	}
	if !o.IncludePackages && (o.Compare != "" || o.SaveBaseline != "") {
		return fmt.Errorf("baseline operations require package inventory")
	}
	if sameTarget(o.Compare, o.SaveBaseline) || sameTarget(o.Output, o.Compare) ||
		sameTarget(o.Output, o.SaveBaseline) {
		return fmt.Errorf("compare, save-baseline, and report output must use distinct files")
	}
	return nil
}

func newAuditor(o Options, runner Runner, now time.Time) *Auditor {
	return &Auditor{
		Opt: o, Runner: runner, now: now,
		inventory: []Package{},
		Report: Report{
			Schema: 2, Version: version, GeneratedAt: now.UTC().Format(time.RFC3339),
			Packages: []Package{}, Repositories: []Repository{}, Transactions: []Transaction{},
			Findings: []Finding{}, Commands: []CommandResult{}, Collect: map[string]SourceStatus{},
		},
	}
}

func (a *Auditor) collect(ctx context.Context) {
	for _, source := range []string{"packages", "repositories", "transactions", "verification", "updates", "history"} {
		a.status(source, "not_requested", "")
	}
	tool := a.collectSystem(ctx)
	if a.Opt.IncludePackages && ctx.Err() == nil {
		a.collectPackages(ctx)
	}
	if a.Opt.IncludeRepos && ctx.Err() == nil {
		a.collectRepos(ctx)
	}
	if a.Opt.IncludeTransactions && ctx.Err() == nil {
		a.collectTransactions(ctx, tool)
	}
	if a.Opt.Verify && ctx.Err() == nil {
		a.collectVerification(ctx)
	}
	if a.Opt.CheckUpdates && ctx.Err() == nil {
		a.collectUpdates(ctx, tool)
	}
	if a.Opt.DNFHistory && ctx.Err() == nil {
		a.collectHistorySummary(ctx, tool)
	}
	a.auditPackages(ctx)
	a.auditRepos()
	if err := ctx.Err(); err != nil {
		a.finding("COLLECTION_CANCELLED", "error", "collection", err.Error())
		a.status("overall", "partial", err.Error())
	} else {
		a.status("overall", "complete", "requested collectors finished; consult individual source states")
		for _, state := range a.Report.Collect {
			if state.State == "failed" || state.State == "partial" || state.State == "unavailable" {
				a.status("overall", "partial", "one or more source collectors were unavailable or incomplete")
				break
			}
		}
	}
}

func run(parent context.Context, args []string, out, errOut io.Writer, runner Runner, now func() time.Time) int {
	o, done, err := parseOptions(args, out, errOut)
	if err != nil {
		fmt.Fprintln(errOut, "rpm-auditor:", err)
		return 2
	}
	if done {
		return 0
	}
	ctx, cancel := context.WithTimeout(parent, o.Timeout)
	defer cancel()

	a := newAuditor(o, runner, now())
	a.collect(ctx)

	// A partial or absent inventory must never be hashed or saved as a
	// complete baseline. Compare before saving any new baseline.
	if o.Compare != "" || o.SaveBaseline != "" {
		if a.Report.Collect["packages"].State != "complete" || ctx.Err() != nil {
			a.finding("BASELINE_INCOMPLETE", "error", "baseline", "baseline operation refused: complete inventory required")
		} else {
			compareOK := true
			if o.Compare != "" {
				if err := a.compareBaseline(o.Compare); err != nil {
					compareOK = false
					a.finding("BASELINE_READ", "error", "baseline", err.Error())
				}
			}
			if o.SaveBaseline != "" && compareOK {
				if err := saveBaseline(o.SaveBaseline, a.inventory, a.now); err != nil {
					a.finding("BASELINE_WRITE", "error", "baseline", err.Error())
				}
			}
		}
	}

	a.finalize()
	if err := a.writeReport(out); err != nil {
		fmt.Fprintln(errOut, "rpm-auditor:", err)
		return 2
	}
	if a.Report.Summary.ErrorCount > 0 {
		fmt.Fprintln(errOut, "rpm-auditor: audit failed or inventory is incomplete; inspect report findings")
		return 2
	}
	if !o.Quiet && a.Report.Collect["overall"].State == "partial" {
		fmt.Fprintln(errOut, "rpm-auditor: some requested evidence was unavailable; inspect collection status")
	}
	if o.Strict && a.Report.Summary.WarningCount > 0 {
		return 1
	}
	return 0
}
