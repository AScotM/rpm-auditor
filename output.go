// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

func (a *Auditor) writeReport(out io.Writer) error {
	render := func(w io.Writer) error {
		switch a.Opt.Format {
		case "json":
			encoder := json.NewEncoder(w)
			encoder.SetIndent("", "  ")
			return encoder.Encode(a.Report)
		case "csv":
			return a.writeCSV(w)
		case "ndjson":
			return a.writeNDJSON(w)
		default:
			return a.writeText(w)
		}
	}
	if a.Opt.Output != "" {
		return atomicWrite(a.Opt.Output, render)
	}
	return render(out)
}

func (a *Auditor) writeCSV(w io.Writer) error {
	writer := csv.NewWriter(w)
	if err := writer.Write([]string{"name", "epoch", "version", "release", "arch", "vendor",
		"license", "size_bytes", "install_time", "categories"}); err != nil {
		return err
	}
	for _, p := range a.Report.Packages {
		record := []string{p.Name, p.Epoch, p.Version, p.Release, p.Arch, p.Vendor, p.License,
			strconv.FormatInt(p.Size, 10), strconv.FormatInt(p.InstallTime, 10), strings.Join(p.Categories, ";")}
		if err := writer.Write(record); err != nil {
			return err
		}
	}
	writer.Flush()
	return writer.Error()
}

func (a *Auditor) writeNDJSON(w io.Writer) error {
	encoder := json.NewEncoder(w)
	record := func(kind string, data any) error {
		return encoder.Encode(map[string]any{"kind": kind, "data": data})
	}
	if err := record("system", a.Report.System); err != nil {
		return err
	}
	for _, p := range a.Report.Packages {
		if err := record("package", p); err != nil {
			return err
		}
	}
	for _, r := range a.Report.Repositories {
		if err := record("repository", r); err != nil {
			return err
		}
	}
	for _, t := range a.Report.Transactions {
		if err := record("transaction", t); err != nil {
			return err
		}
	}
	for _, v := range a.Report.Verification {
		if err := record("verification", v); err != nil {
			return err
		}
	}
	for _, f := range a.Report.Findings {
		if err := record("finding", f); err != nil {
			return err
		}
	}
	for _, command := range a.Report.Commands {
		if err := record("command", command); err != nil {
			return err
		}
	}
	if a.Report.BaselineDiff != nil {
		if err := record("baseline_diff", a.Report.BaselineDiff); err != nil {
			return err
		}
	}
	if err := record("collection", a.Report.Collect); err != nil {
		return err
	}
	if a.Report.Fingerprint != "" {
		if err := encoder.Encode(map[string]any{
			"kind": "fingerprint", "algorithm": a.Report.FingerprintAlgorithm,
			"value": a.Report.Fingerprint,
		}); err != nil {
			return err
		}
	}
	return record("summary", a.Report.Summary)
}

// Metadata may contain arbitrary control characters. Keep terminal output
// printable; machine-readable formats preserve escaped value semantics.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
}

func textField(s string, n int) string {
	return excerpt(printable(s), n)
}

func (a *Auditor) writeText(out io.Writer) error {
	w := bufio.NewWriter(out)
	s := a.Report.Summary
	fmt.Fprintf(w, "RPM AUDITOR %s | %s | %s\n", version, printable(a.Report.System.Hostname), a.Report.GeneratedAt)
	fmt.Fprintln(w, strings.Repeat("-", 74))
	fmt.Fprintf(w, "RPM: %s  DNF: %s\n", printable(a.Report.System.RPMVersion), printable(a.Report.System.DNFVersion))
	fmt.Fprintf(w, "Inventory: %d packages (%d displayed)   Repositories: %d (%d declared enabled)\n",
		s.InventoryPackages, s.Packages, s.Repositories, s.EnabledRepos)
	fmt.Fprintf(w, "Transactions: %d   Installed bytes: %d\n", s.Transactions, s.TotalInstalledBytes)
	fmt.Fprintf(w, "Findings: %d (%d errors, %d warnings, %d info; %d retained, %d omitted)\n",
		s.Findings, s.ErrorCount, s.WarningCount, s.InfoCount, s.RetainedFindings, s.OmittedFindings)
	if a.Report.Fingerprint != "" {
		fmt.Fprintf(w, "Inventory SHA256: %s\n", a.Report.Fingerprint)
	} else {
		fmt.Fprintln(w, "Inventory SHA256: unavailable (not requested or incomplete)")
	}

	fmt.Fprintln(w, "\nCOLLECTION")
	keys := make([]string, 0, len(a.Report.Collect))
	for key := range a.Report.Collect {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		status := a.Report.Collect[key]
		if status.State != "not_requested" {
			fmt.Fprintf(w, "%-15s %-13s %s\n", key, status.State, printable(status.Detail))
		}
	}
	if len(a.Report.Packages) > 0 {
		fmt.Fprintln(w, "\nPACKAGES")
		for _, p := range a.Report.Packages {
			fmt.Fprintf(w, "%-38s %-24s %-12s %s\n", textField(p.Name, 38),
				textField(p.Epoch+":"+p.Version+"-"+p.Release, 24), textField(p.Arch, 12),
				printable(strings.Join(p.Categories, ",")))
		}
	}
	if len(a.Report.Repositories) > 0 {
		fmt.Fprintln(w, "\nREPOSITORIES (declared settings)")
		for _, r := range a.Report.Repositories {
			fmt.Fprintf(w, "%-30s enabled=%-5t %s\n", textField(r.ID, 30), r.Enabled, printable(r.Name))
		}
	}
	if len(a.Report.Transactions) > 0 {
		fmt.Fprintln(w, "\nRECENT PACKAGE TRANSACTIONS")
		for _, t := range a.Report.Transactions {
			fmt.Fprintf(w, "%s %-12s %s\n", printable(t.Time), printable(t.Action), printable(t.Package))
		}
	}
	if a.Report.BaselineDiff != nil {
		d := a.Report.BaselineDiff
		fmt.Fprintf(w, "\nBASELINE DRIFT: %d added identities, %d removed identities, %d unambiguous changes\n",
			len(d.Added), len(d.Removed), len(d.Changed))
	}
	if len(a.Report.Findings) > 0 {
		fmt.Fprintln(w, "\nFINDINGS")
		for _, f := range a.Report.Findings {
			fmt.Fprintf(w, "[%s] %s %s: %s\n", f.Level, f.Code, printable(f.Subject), printable(f.Message))
		}
	}
	return w.Flush()
}
