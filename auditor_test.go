// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)

type fakeRunner struct {
	available map[string]bool
	calls     []string
	handler   func(string, []string) Execution
}

func (f *fakeRunner) LookPath(name string) (string, error) {
	if f.available[name] {
		return "/mock/" + name, nil
	}
	return "", os.ErrNotExist
}
func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) Execution {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if ctx.Err() != nil {
		return Execution{ExitCode: -1, Err: ctx.Err()}
	}
	r := f.handler(name, args)
	r.StdoutBytes = int64(len(r.Stdout))
	r.StderrBytes = int64(len(r.Stderr))
	return r
}
func ok(stdout string) Execution { return Execution{Stdout: stdout} }
func exit(code int, stdout string) Execution {
	return Execution{ExitCode: code, Stdout: stdout, Err: fmt.Errorf("exit status %d", code)}
}

func fixturePackage(name, version, arch string) Package {
	return Package{
		Name: name, Epoch: "0", Version: version, Release: "1.fc46", Arch: arch,
		InstallTime: 1760000000, Size: 12345, Vendor: "Fedora Project",
		Packager: "Fedora", License: "GPL-2.0-or-later", URL: "https://example.invalid",
		Summary: "fixture\tmetadata\nline", BuildTime: 1750000000,
		SourceRPM: name + ".src.rpm", Group: "System",
	}
}

func packageRow(p Package, q rpmQuery, signatureCounts ...int) string {
	fields := []string{
		p.Name, p.Epoch, p.Version, p.Release, p.Arch,
		fmt.Sprint(p.InstallTime), fmt.Sprint(p.Size), p.Vendor, p.Packager,
		p.License, p.URL, p.Summary, p.SourceRPM, fmt.Sprint(p.BuildTime), p.Group,
	}
	for i, col := range q.columns {
		if col.text && q.jsonStrings {
			encoded, _ := json.Marshal(fields[i])
			fields[i] = string(encoded)
		}
	}
	for _, count := range signatureCounts {
		fields = append(fields, fmt.Sprint(count))
	}
	return strings.Join(fields, "\t") + "\n"
}

var modernTags = map[string]bool{"LONGSIZE": true, "OPENPGP": true, "RSAHEADER": true}

func inventoryRunner(packages []Package, verification string) *fakeRunner {
	q := makeRPMQuery(modernTags, true)
	var output strings.Builder
	for _, p := range packages {
		output.WriteString(packageRow(p, q, 1, 0))
	}
	return &fakeRunner{
		available: map[string]bool{"rpm": true},
		handler: func(name string, args []string) Execution {
			switch {
			case name == "rpm" && args[0] == "--version":
				return ok("RPM version 6.0.0\n")
			case name == "rpm" && args[0] == "--querytags":
				return ok("LONGSIZE\nOPENPGP\nRSAHEADER\n")
			case name == "rpm" && args[0] == "-qa":
				return ok(output.String())
			case name == "rpm" && reflect.DeepEqual(args, []string{"-Va", "--noscripts"}):
				return exit(1, verification)
			default:
				return exit(2, "")
			}
		},
	}
}

func invoke(t *testing.T, runner Runner, args ...string) (int, Report, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	all := append([]string{"--format", "json", "--repos=false", "--transactions=false"}, args...)
	code := run(context.Background(), all, &out, &errOut, runner, func() time.Time { return testNow })
	var report Report
	if out.Len() != 0 {
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatalf("invalid JSON report: %v\n%s", err, out.String())
		}
	}
	return code, report, errOut.String()
}

func hasFinding(report Report, code string) bool {
	for _, f := range report.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func TestAllClassificationRulesPreserved(t *testing.T) {
	if len(categoryRules) != 122 {
		t.Fatalf("lost original category rules: %d", len(categoryRules))
	}
	for _, name := range []string{"rpm", "dnf", "dnf5", "libdnf5", "libdnf5-devel", "python3-libdnf5"} {
		if !matchesCategory(classify(Package{Name: name}), "package-management") {
			t.Errorf("%s not classified as package management", name)
		}
	}
	if matchesCategory(classify(Package{Name: "not-dnf5"}), "package-management") {
		t.Error("substring matched as package prefix")
	}
}

func TestModernQueryAndEscapedPackageMetadata(t *testing.T) {
	q := makeRPMQuery(modernTags, true)
	format := q.format()
	for _, expected := range []string{"%{NAME:json}", "%{LONGSIZE}", "%{OPENPGP:arraysize}", "%|RSAHEADER?"} {
		if !strings.Contains(format, expected) {
			t.Errorf("query missing %s: %s", expected, format)
		}
	}
	p := fixturePackage("dnf5", "5.4", "x86_64")
	p.Size = 6_000_000_000
	parsed, err := parsePackage(strings.TrimSuffix(packageRow(p, q, 2, 1), "\n"), q)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Size != p.Size || parsed.SignatureCount != 2 ||
		!reflect.DeepEqual(parsed.SignatureTags, []string{"OPENPGP", "RSAHEADER"}) ||
		parsed.Summary != p.Summary {
		t.Fatalf("metadata mismatch: %+v", parsed)
	}
}

func TestStrictCountsIndependentOfFilterOrCap(t *testing.T) {
	p := fixturePackage("dnf5", "5.4", "x86_64")
	for _, flags := range [][]string{
		{"--strict", "--max-findings", "0"},
		{"--strict", "--level", "info"},
		{"--strict", "--max-findings", "1"},
	} {
		runner := inventoryRunner([]Package{p}, ".M.......    /usr/bin/test-mode\n")
		code, report, _ := invoke(t, runner, append([]string{"--verify"}, flags...)...)
		if code != 1 || report.Summary.WarningCount != 1 {
			t.Errorf("%v: strict failed, code=%d summary=%+v", flags, code, report.Summary)
		}
		if report.Collect["verification"].State != "complete" {
			t.Errorf("normal verification difference marked incomplete: %+v", report.Collect)
		}
		if !strings.Contains(strings.Join(runner.calls, "\n"), "rpm -Va --noscripts") {
			t.Error("verification scriptlets were not disabled")
		}
	}
}

func TestSeverityRetentionPrioritizesWarnings(t *testing.T) {
	a := newAuditor(Options{MaxFindings: 2}, nil, testNow)
	a.finding("I1", "info", "first", "info")
	a.finding("I2", "info", "second", "info")
	a.finding("W1", "warning", "third", "warning")
	a.finding("E1", "error", "fourth", "error")
	a.finalize()
	if a.Report.Summary.Findings != 4 || a.Report.Summary.OmittedFindings != 2 ||
		a.Report.Findings[0].Code != "E1" || a.Report.Findings[1].Code != "W1" {
		t.Fatalf("severity retention: %+v %+v", a.Report.Summary, a.Report.Findings)
	}
}

func TestVerificationFlagDecoding(t *testing.T) {
	cases := []struct{ line, code, level string }{
		{".M.......    /usr/bin/prog", "VERIFY_MODE", "warning"},
		{"..5....T. c /etc/example.conf", "VERIFY_MIXED", "info"},
		{".M....... n /etc/example.conf", "VERIFY_MODE", "warning"},
		{"...D.....    /dev/example", "VERIFY_DEVICE", "warning"},
		{"....L....    /usr/bin/link", "VERIFY_LINK", "warning"},
		{".....UG..    /etc/example", "VERIFY_OWNERSHIP", "warning"},
		{"........P    /usr/bin/capability", "VERIFY_CAPABILITIES", "warning"},
		{"..?...... c /etc/example.conf", "VERIFY_INDETERMINATE", "warning"},
		{"..5......    /path/with c space", "VERIFY_CONTENT", "warning"},
		{"missing   c /etc/file", "VERIFY_MISSING", "warning"},
		{"error: rpm database unavailable", "VERIFY_UNPARSED", "warning"},
	}
	for _, tc := range cases {
		record, code := parseVerification(tc.line)
		if code != tc.code || record.Level != tc.level {
			t.Errorf("%s => %s/%s; want %s/%s", tc.line, code, record.Level, tc.code, tc.level)
		}
	}
}

func TestRepoFlagsAndCredentialRedaction(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.repo")
	data := `[disabled]
name=Disabled
enabled=no
gpgcheck=false
baseurl=https://user:token@example.invalid/disabled?secret=abc
[rawhide]
name=Rawhide
enabled=ON
baseurl=https://example.invalid/one
    https://example.invalid/two?token=hidden
pkg_gpgcheck=0
gpgcheck=yes
repo_gpgcheck=off
excludepkgs=one
  two
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	a := newAuditor(Options{RepoDir: dir, MaxFindings: 100}, nil, testNow)
	a.collectRepos(context.Background())
	a.auditRepos()
	a.finalize()
	if len(a.Report.Repositories) != 2 || a.Report.Repositories[0].Enabled || !a.Report.Repositories[1].Enabled {
		t.Fatalf("boolean parsing failed: %+v", a.Report.Repositories)
	}
	if len(strings.Fields(a.Report.Repositories[1].BaseURL)) != 2 ||
		a.Report.Repositories[1].Exclude != "one two" ||
		strings.Contains(a.Report.Repositories[0].BaseURL, "token") ||
		strings.Contains(a.Report.Repositories[1].BaseURL, "hidden") {
		t.Fatalf("repo metadata incorrect: %+v", a.Report.Repositories)
	}
	if !hasFinding(a.Report, "REPO_GPG_DISABLED") || !hasFinding(a.Report, "REPO_GPG_CONFLICT") ||
		!hasFinding(a.Report, "REPO_METADATA_GPG") {
		t.Fatalf("missing repo findings: %+v", a.Report.Findings)
	}
}

func TestLogParserRejectsCommandLineAndUsesRecentRing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnf.log")
	text := "2026-12-25T09:30:01+00:00 DEBUG Command: dnf upgrade --refresh\n" +
		"2026-12-25T09:31:03+0200 INFO Upgraded: kernel-core-1.x86_64\n" +
		"2026-12-25T09:32:03+0200 SUBDEBUG Install: test-1.x86_64\n" +
		"2026-12-25T09:33:03+0200 INFO Erased: old-1.x86_64\n"
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	all, err := readLogTransactions(context.Background(), path, 10)
	if err != nil || len(all) != 3 || all[0].Time != "2026-12-25T07:31:03Z" {
		t.Fatalf("log records: %+v, %v", all, err)
	}
	last, err := readLogTransactions(context.Background(), path, 2)
	if err != nil || len(last) != 2 || last[0].Package != "test-1.x86_64" || last[1].Action != "erased" {
		t.Fatalf("ring invalid: %+v, %v", last, err)
	}
}

func TestStructuredDNF5HistoryAndUpdateExit100(t *testing.T) {
	f := &fakeRunner{
		available: map[string]bool{"dnf5": true},
		handler: func(name string, args []string) Execution {
			switch strings.Join(args, " ") {
			case "--version":
				return ok("dnf5 version 5.3.0")
			case "history list --json":
				return ok(`[{"id":2,"status":"Ok"},{"id":3,"status":"Ok"},{"id":1,"status":"Ok"}]`)
			case "history info 3 --json":
				return ok(`[{"id":3,"end_time":1760000000,"status":"Ok","packages":[{"nevra":"kernel-0:7.4-1.x86_64","action":"Install","repository":"rawhide"},{"nevra":"kernel-core-0:7.4-1.x86_64","action":"Install","reason":"Dependency"}]}]`)
			case "history info 2 --json":
				return ok(`[{"id":2,"end_time":1750000000,"status":"Ok","packages":[{"nevra":"dnf5-0:5.4-1.x86_64","action":"Upgrade"}]}]`)
			case "-q check-upgrade --refresh":
				return exit(100, "dnf5.x86_64 5.5-1.fc46 rawhide\n")
			default:
				return exit(2, "")
			}
		},
	}
	code, report, _ := invoke(t, f, "--packages=false", "--transactions=true", "--history-source=dnf5",
		"--max-transactions=3", "--history-depth=2", "--dnf-history", "--check-updates")
	if code != 0 || len(report.Transactions) != 3 || report.Transactions[0].TransactionID != 2 ||
		report.Transactions[1].TransactionID != 3 || !hasFinding(report, "AVAILABLE_UPDATES") ||
		report.Collect["updates"].State != "complete" || report.Collect["history"].State != "complete" {
		t.Fatalf("DNF5 integration failed: code %d, report %+v", code, report)
	}
	if strings.Contains(strings.Join(f.calls, "\n"), "history info 1") {
		t.Fatal("history-depth not respected")
	}
}

func TestLegacyQueryFallback(t *testing.T) {
	q := makeRPMQuery(map[string]bool{"SIGPGP": true}, false)
	p := fixturePackage("dnf", "4", "x86_64")
	p.Summary = "legacy metadata"
	f := &fakeRunner{available: map[string]bool{"rpm": true}, handler: func(name string, args []string) Execution {
		switch args[0] {
		case "--version":
			return ok("RPM version 4.14")
		case "--querytags":
			return ok("SIGPGP\n")
		case "-qa":
			if strings.Contains(args[2], ":json") {
				return exit(1, "")
			}
			return ok(packageRow(p, q, 1))
		default:
			return exit(2, "")
		}
	}}
	code, report, _ := invoke(t, f)
	if code != 0 || len(report.Packages) != 1 || !hasFinding(report, "RPM_QUERY_FALLBACK") ||
		report.Packages[0].Signature != "legacy signature metadata present" {
		t.Fatalf("legacy fallback failed: %+v %d", report, code)
	}
}

func TestIncompleteInventoryCannotCreateBaseline(t *testing.T) {
	f := inventoryRunner([]Package{fixturePackage("rpm", "6", "x86_64")}, "")
	original := f.handler
	f.handler = func(name string, args []string) Execution {
		r := original(name, args)
		if args[0] == "-qa" {
			r.Stdout += "bad\trow\n"
		}
		return r
	}
	target := filepath.Join(t.TempDir(), "baseline.json")
	code, report, _ := invoke(t, f, "--save-baseline", target)
	if code != 2 || report.Collect["packages"].State != "partial" || report.Fingerprint != "" ||
		!hasFinding(report, "BASELINE_INCOMPLETE") {
		t.Fatalf("incomplete inventory incorrectly accepted: %d %+v", code, report)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("incomplete inventory created baseline")
	}
}

func TestQueryStderrDoesNotBecomePackage(t *testing.T) {
	f := inventoryRunner([]Package{fixturePackage("rpm", "6", "x86_64")}, "")
	original := f.handler
	f.handler = func(name string, args []string) Execution {
		r := original(name, args)
		if args[0] == "-qa" {
			r.Stderr = "rpm: database error\n"
		}
		return r
	}
	code, report, _ := invoke(t, f)
	if code != 2 || len(report.Packages) != 1 || report.Fingerprint != "" ||
		!hasFinding(report, "RPM_QUERY_DIAGNOSTIC") {
		t.Fatalf("mixed diagnostics handled incorrectly: %d %+v", code, report)
	}
}

func TestFiltersDoNotAlterAuditOrBaseline(t *testing.T) {
	p := fixturePackage("kernel", "7.4", "x86_64")
	p.BuildTime = testNow.Add(48 * time.Hour).Unix()
	f := inventoryRunner([]Package{p, fixturePackage("dnf5", "5.4", "x86_64")}, "")
	target := filepath.Join(t.TempDir(), "full.json")
	code, report, _ := invoke(t, f, "--package", "dnf5", "--strict", "--save-baseline", target)
	if code != 1 || len(report.Packages) != 1 || report.Summary.InventoryPackages != 2 ||
		!hasFinding(report, "FUTURE_BUILD") {
		t.Fatalf("view filter changed complete audit: %+v", report)
	}
	baseline, legacy, err := loadBaseline(target)
	if err != nil || legacy || len(baseline.Packages) != 2 || baseline.Fingerprint != report.Fingerprint {
		t.Fatalf("baseline scope incorrect: %+v %v", baseline, err)
	}
}

func TestFingerprintNormalizationAndMultiplicity(t *testing.T) {
	a := fixturePackage("kernel", "7.4", "x86_64")
	b := fixturePackage("dnf5", "5.4", "x86_64")
	before := inventoryFingerprint([]Package{a, b})
	a.Epoch = "(none)"
	if before != inventoryFingerprint([]Package{b, a}) {
		t.Error("fingerprint changed on ordering or missing epoch normalization")
	}
	if before == inventoryFingerprint([]Package{a, b, b}) {
		t.Error("duplicate package multiplicity disappeared")
	}
}

func TestBaselineComparisonInstallOnlyAndUnambiguousChanges(t *testing.T) {
	old := []Package{
		fixturePackage("kernel", "7.3", "x86_64"),
		fixturePackage("kernel", "7.4", "x86_64"),
		fixturePackage("dnf5", "5.3", "x86_64"),
	}
	current := []Package{
		fixturePackage("kernel", "7.4", "x86_64"),
		fixturePackage("kernel", "7.5", "x86_64"),
		fixturePackage("dnf5", "5.4", "x86_64"),
	}
	diff := compareInventories(old, current, false)
	if len(diff.Added) != 1 || len(diff.Removed) != 1 || len(diff.Changed) != 1 ||
		diff.Changed[0].Name != "dnf5" || !strings.Contains(diff.Added[0].NEVRA, "7.5") {
		t.Fatalf("unexpected drift: %+v", diff)
	}
}

func TestBaselineRejectsSameTargetAndAliases(t *testing.T) {
	f := inventoryRunner(nil, "")
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(path, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	alias := path + ".link"
	if err := os.Link(path, alias); err != nil {
		t.Fatal(err)
	}
	code, _, _ := invoke(t, f, "--save-baseline", alias, "--compare", path)
	if code != 2 || len(f.calls) != 0 {
		t.Fatalf("overlapping targets accepted: code %d calls %v", code, f.calls)
	}
	content, _ := os.ReadFile(path)
	if string(content) != "[]" {
		t.Fatal("overlapping targets destroyed baseline")
	}
}

func TestBaselineHashTamperingAndLegacy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "baseline.json")
	p := fixturePackage("rpm", "6", "x86_64")
	if err := saveBaseline(path, []Package{p}, testNow); err != nil {
		t.Fatal(err)
	}
	bytes, _ := os.ReadFile(path)
	tampered := strings.Replace(string(bytes), `"version": "6"`, `"version": "7"`, 1)
	if err := os.WriteFile(path, []byte(tampered), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadBaseline(path); err == nil {
		t.Fatal("altered NEVRA accepted without matching fingerprint")
	}
	raw, _ := json.Marshal([]Package{p})
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if result, legacy, err := loadBaseline(path); !legacy || err != nil || len(result.Packages) != 1 {
		t.Fatalf("legacy baseline rejected: %+v %t %v", result, legacy, err)
	}
}

func TestAtomicWritePreservesExistingOnFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	err := atomicWrite(path, func(w io.Writer) error {
		_, _ = io.WriteString(w, "incomplete")
		return errors.New("injected write failure")
	})
	content, _ := os.ReadFile(path)
	if err == nil || string(content) != "old" {
		t.Fatalf("failed write replaced prior content: %q, %v", content, err)
	}
	if err := atomicWrite(path, func(w io.Writer) error {
		_, err := io.WriteString(w, "new")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatalf("output permissions %o", info.Mode().Perm())
	}
}

func TestBoundedCommandCaptureAndSeparateStreams(t *testing.T) {
	b := capBuffer{limit: 5}
	n, err := b.Write([]byte("abcdefgh"))
	if n != 8 || err != nil || b.count != 8 || !b.truncated || b.buffer.String() != "abcde" {
		t.Fatalf("bounded buffer incorrect: %+v", b)
	}
	r := (ExecRunner{}).Run(context.Background(), "sh", "-c", "printf hello; printf warning >&2")
	if executionError(r) != nil || r.Stdout != "hello" || r.Stderr != "warning" {
		t.Fatalf("streams not separated: %+v", r)
	}
}

func TestCancellationProducesFailureNotCleanAudit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, stderr bytes.Buffer
	code := run(ctx, []string{"--format=json", "--repos=false", "--transactions=false"},
		&out, &stderr, inventoryRunner(nil, ""), func() time.Time { return testNow })
	var report Report
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || code != 2 ||
		!hasFinding(report, "COLLECTION_CANCELLED") || report.Fingerprint != "" {
		t.Fatalf("cancelled audit looked successful: %d %v %+v", code, err, report)
	}
}

func TestOutputModesAndDefaultPrivateDiagnostics(t *testing.T) {
	f := inventoryRunner([]Package{fixturePackage("rpm", "6", "x86_64")}, "")
	code, report, _ := invoke(t, f)
	if code != 0 || report.Fingerprint == "" || len(report.Commands) == 0 {
		t.Fatalf("JSON report missing core evidence: %d %+v", code, report)
	}
	for _, command := range report.Commands {
		if command.Output != "" || command.Stderr != "" {
			t.Error("raw command previews retained by default")
		}
	}
	for _, format := range []string{"csv", "ndjson", "text"} {
		var out, stderr bytes.Buffer
		code := run(context.Background(), []string{"--format", format, "--repos=false", "--transactions=false"},
			&out, &stderr, f, func() time.Time { return testNow })
		if code != 0 {
			t.Fatalf("%s output failed: %s", format, stderr.String())
		}
		switch format {
		case "csv":
			rows, err := csv.NewReader(&out).ReadAll()
			if err != nil || len(rows) != 2 || rows[1][0] != "rpm" {
				t.Fatalf("invalid CSV: %+v %v", rows, err)
			}
		case "ndjson":
			for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
				if !json.Valid([]byte(line)) {
					t.Fatalf("invalid NDJSON record: %q", line)
				}
			}
		case "text":
			if !strings.Contains(out.String(), "RPM AUDITOR 2.0.0") || !strings.Contains(out.String(), "Inventory SHA256:") {
				t.Fatal("text summary missing")
			}
		}
	}
}
