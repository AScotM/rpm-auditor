// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

// RPM documents nine positions: S M 5 D L U G T P. A question mark
// means a check could not be performed, not a confirmed change.
const verificationPositions = "SM5DLUGTP"

var (
	verifyRecordPattern  = regexp.MustCompile(`^([.S?][.M?][.5?][.D?][.L?][.U?][.G?][.T?][.P?])\s+(?:([a-z]+)\s+)?(/.*)$`)
	missingRecordPattern = regexp.MustCompile(`^missing\s+(?:([a-z]+)\s+)?(/.*)$`)
)

var verifyTests = [...]string{
	"size", "mode", "digest", "device", "symlink",
	"user", "group", "mtime", "capabilities",
}

func parseVerification(line string) (VerificationRecord, string) {
	line = strings.TrimSpace(line)
	if match := missingRecordPattern.FindStringSubmatch(line); len(match) > 0 {
		return VerificationRecord{Missing: true, Attributes: match[1], Path: match[2],
			Tests: []string{"missing"}, Level: "warning"}, "VERIFY_MISSING"
	}
	match := verifyRecordPattern.FindStringSubmatch(line)
	if len(match) == 0 {
		return VerificationRecord{Unparsed: excerpt(line, 350), Level: "warning"}, "VERIFY_UNPARSED"
	}
	record := VerificationRecord{
		Flags: match[1], Attributes: match[2], Path: match[3],
		Tests: []string{}, Level: "warning",
	}
	if record.Flags == "........." {
		record.Level = "info"
		return record, "VERIFY_UNCHANGED"
	}
	codes := map[string]bool{}
	securityRelevant := false
	for i, char := range []byte(record.Flags) {
		if char == '.' {
			continue
		}
		if char == '?' {
			record.Tests = append(record.Tests, verifyTests[i]+":unknown")
			codes["VERIFY_INDETERMINATE"] = true
			securityRelevant = true
			continue
		}
		// Different test classes are represented separately in the record.
		if char != verificationPositions[i] {
			continue
		}
		record.Tests = append(record.Tests, verifyTests[i])
		switch char {
		case 'S', '5':
			codes["VERIFY_CONTENT"] = true
		case 'M':
			codes["VERIFY_MODE"] = true
			securityRelevant = true
		case 'D':
			codes["VERIFY_DEVICE"] = true
			securityRelevant = true
		case 'L':
			codes["VERIFY_LINK"] = true
			securityRelevant = true
		case 'U', 'G':
			codes["VERIFY_OWNERSHIP"] = true
			securityRelevant = true
		case 'T':
			codes["VERIFY_MTIME"] = true
		case 'P':
			codes["VERIFY_CAPABILITIES"] = true
			securityRelevant = true
		}
	}
	// Downgrade expected content/mtime drift of config files only. Mode,
	// ownership, capabilities, links, device changes and unknown checks
	// remain warnings even on configuration files.
	config := strings.ContainsAny(record.Attributes, "cn")
	if config && !securityRelevant {
		record.Level = "info"
	}
	if len(codes) == 1 {
		for code := range codes {
			return record, code
		}
	}
	return record, "VERIFY_MIXED"
}

func (a *Auditor) collectVerification(ctx context.Context) {
	if _, err := a.Runner.LookPath("rpm"); err != nil {
		a.status("verification", "unavailable", "rpm not available")
		a.finding("VERIFY_UNAVAILABLE", "warning", "rpm", "verification requested but RPM is unavailable")
		return
	}
	// Verification scriptlets are explicitly disabled, including when the
	// administrator runs the auditor with elevated privileges.
	r := a.command(ctx, "rpm", "-Va", "--noscripts")
	state := "complete"
	if ctx.Err() != nil || r.Truncated || (r.ExitCode != 0 && r.ExitCode != 1) ||
		(r.Err != nil && r.ExitCode == 0) {
		state = "partial"
		a.finding("VERIFY_ERROR", "warning", "rpm -Va --noscripts", "verification did not complete successfully")
	}
	count := 0
	for _, line := range strings.Split(r.Stdout, "\n") {
		if ctx.Err() != nil {
			state = "partial"
			break
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		record, code := parseVerification(line)
		if code == "VERIFY_UNCHANGED" {
			continue
		}
		if code == "VERIFY_UNPARSED" {
			state = "partial"
		}
		count++
		// Bound structured verification records too; finding severity counts
		// still include all parsed results.
		if len(a.Report.Verification) < a.Opt.MaxFindings {
			a.Report.Verification = append(a.Report.Verification, record)
		}
		subject := record.Path
		if subject == "" {
			subject = "rpm -Va --noscripts"
		}
		a.finding(code, record.Level, subject, excerpt(line, 350))
	}
	if strings.TrimSpace(r.Stderr) != "" {
		state = "partial"
		a.finding("VERIFY_DIAGNOSTIC", "warning", "rpm -Va --noscripts",
			"RPM emitted diagnostics; inspect the command separately or enable --diagnostics")
	}
	if r.ExitCode == 1 && count == 0 {
		state = "partial"
		a.finding("VERIFY_NO_RECORDS", "warning", "rpm -Va --noscripts", "verification returned failure without parsed records")
	}
	a.Report.Summary.VerificationRecords = count
	a.status("verification", state, fmt.Sprintf("%d change/diagnostic records; verification scriptlets disabled", count))
}
