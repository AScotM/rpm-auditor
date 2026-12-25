// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const maxRecordBytes = 2 * 1024 * 1024

type queryColumn struct {
	tag  string
	text bool
}

type rpmQuery struct {
	columns     []queryColumn
	signatures  []string
	jsonStrings bool
}

func makeRPMQuery(tags map[string]bool, jsonStrings bool) rpmQuery {
	sizeTag := "SIZE"
	if tags["LONGSIZE"] {
		sizeTag = "LONGSIZE"
	}
	q := rpmQuery{
		columns: []queryColumn{
			{"NAME", true}, {"EPOCH", false}, {"VERSION", true},
			{"RELEASE", true}, {"ARCH", true}, {"INSTALLTIME", false},
			{sizeTag, false}, {"VENDOR", true}, {"PACKAGER", true},
			{"LICENSE", true}, {"URL", true}, {"SUMMARY", true},
			{"SOURCERPM", true}, {"BUILDTIME", false}, {"GROUP", true},
		},
		jsonStrings: jsonStrings,
	}
	for _, tag := range []string{"OPENPGP", "RSAHEADER", "DSAHEADER", "SIGPGP", "SIGGPG"} {
		if tags[tag] {
			q.signatures = append(q.signatures, tag)
		}
	}
	return q
}

// The query uses a fixed number of columns. Modern RPM's :json formatter
// escapes newline/tab characters inside string metadata. Older versions can
// use the plain-separated fallback; malformed records then mark inventory
// incomplete rather than permitting an unsafe baseline.
func (q rpmQuery) format() string {
	parts := make([]string, 0, len(q.columns)+len(q.signatures))
	for _, col := range q.columns {
		formatter := ""
		if col.text && q.jsonStrings {
			formatter = ":json"
		}
		parts = append(parts, "%{"+col.tag+formatter+"}")
	}
	for _, tag := range q.signatures {
		// Query presence / count rather than raw signature blobs. The modern
		// OPENPGP tag is an array; legacy tags contain a single signature.
		present := "1"
		if tag == "OPENPGP" {
			present = "%{OPENPGP:arraysize}"
		}
		parts = append(parts, "%|"+tag+"?{"+present+"}:{0}|")
	}
	return strings.Join(parts, `\t`) + `\n`
}

func queryTags(output string) map[string]bool {
	result := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 {
			result[strings.ToUpper(strings.TrimPrefix(fields[0], "RPMTAG_"))] = true
		}
	}
	return result
}

func missing(value string) bool {
	return value == "" || strings.EqualFold(value, "(none)") || value == "null"
}

func canonicalEpoch(value string) (string, error) {
	if missing(value) {
		return "0", nil
	}
	n, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return "", fmt.Errorf("invalid epoch")
	}
	return strconv.FormatUint(n, 10), nil
}

func readTextField(raw string, jsonStrings bool) (string, error) {
	if missing(raw) {
		return "", nil
	}
	if jsonStrings {
		var value string
		if err := json.Unmarshal([]byte(raw), &value); err != nil {
			return "", fmt.Errorf("invalid JSON-escaped metadata")
		}
		if missing(value) {
			return "", nil
		}
		return value, nil
	}
	return raw, nil
}

func readNumber(value string) (int64, error) {
	if missing(value) {
		return 0, nil
	}
	result, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid numeric metadata")
	}
	return result, nil
}

func parsePackage(line string, q rpmQuery) (Package, error) {
	f := strings.Split(line, "\t")
	if len(f) != len(q.columns)+len(q.signatures) {
		return Package{}, fmt.Errorf("expected %d columns; got %d", len(q.columns)+len(q.signatures), len(f))
	}
	for i, col := range q.columns {
		if col.text {
			v, err := readTextField(f[i], q.jsonStrings)
			if err != nil {
				return Package{}, fmt.Errorf("%s: %w", col.tag, err)
			}
			f[i] = v
		}
	}
	epoch, err := canonicalEpoch(f[1])
	if err != nil {
		return Package{}, err
	}
	installed, err := readNumber(f[5])
	if err != nil {
		return Package{}, fmt.Errorf("install time: %w", err)
	}
	size, err := readNumber(f[6])
	if err != nil {
		return Package{}, fmt.Errorf("installed size: %w", err)
	}
	built, err := readNumber(f[13])
	if err != nil {
		return Package{}, fmt.Errorf("build time: %w", err)
	}
	p := Package{
		Name: f[0], Epoch: epoch, Version: f[2], Release: f[3], Arch: f[4],
		InstallTime: installed, Size: size, Vendor: f[7], Packager: f[8],
		License: f[9], URL: redactURL(f[10]), Summary: f[11], SourceRPM: f[12],
		BuildTime: built, Group: f[14],
	}
	// RPM public-key pseudo-packages may not carry architecture metadata.
	if p.Name == "gpg-pubkey" && p.Arch == "" {
		p.Arch = "(none)"
	}
	if p.Name == "" || p.Version == "" || p.Release == "" || p.Arch == "" ||
		strings.ContainsAny(p.Name+p.Version+p.Release+p.Arch, "\x00\r\n\t") {
		return Package{}, fmt.Errorf("missing or invalid NEVRA identity")
	}
	for i, tag := range q.signatures {
		count, err := readNumber(f[len(q.columns)+i])
		if err != nil || count < 0 || count > 1000000 {
			return Package{}, fmt.Errorf("invalid signature metadata for %s", tag)
		}
		if count > 0 {
			p.SignatureTags = append(p.SignatureTags, tag)
			if tag == "OPENPGP" {
				p.SignatureCount = int(count)
			}
		}
	}
	switch {
	case len(q.signatures) == 0:
		p.Signature = "unavailable: no supported signature tags detected"
	case p.SignatureCount > 0:
		p.Signature = fmt.Sprintf("OpenPGP metadata present (%d signature(s))", p.SignatureCount)
	case len(p.SignatureTags) > 0:
		p.Signature = "legacy signature metadata present"
	default:
		p.Signature = "signature metadata not present in RPM database"
	}
	p.Categories = classify(p)
	return p, nil
}

type packageParseResult struct {
	packages []Package
	errors   []string
	bad      int
}

func parseInventory(ctx context.Context, output string, q rpmQuery) packageParseResult {
	result := packageParseResult{packages: []Package{}}
	scanner := bufio.NewScanner(strings.NewReader(output))
	scanner.Buffer(make([]byte, 4096), maxRecordBytes)
	line := 0
	for scanner.Scan() {
		line++
		if ctx.Err() != nil {
			result.bad++
			result.errors = append(result.errors, ctx.Err().Error())
			break
		}
		if strings.TrimSpace(scanner.Text()) == "" {
			continue
		}
		p, err := parsePackage(scanner.Text(), q)
		if err != nil {
			result.bad++
			if len(result.errors) < 20 {
				result.errors = append(result.errors, fmt.Sprintf("record %d: %s", line, err))
			}
			continue
		}
		result.packages = append(result.packages, p)
	}
	if err := scanner.Err(); err != nil {
		result.bad++
		result.errors = append(result.errors, err.Error())
	}
	return result
}

func (a *Auditor) collectPackages(ctx context.Context) {
	if _, err := a.Runner.LookPath("rpm"); err != nil {
		a.status("packages", "failed", "rpm executable unavailable")
		a.finding("RPM_UNAVAILABLE", "error", "rpm", "package inventory requested but RPM is unavailable")
		return
	}
	probe := a.command(ctx, "rpm", "--querytags")
	tags := map[string]bool{}
	if executionError(probe) == nil {
		tags = queryTags(probe.Stdout)
	} else {
		a.finding("RPM_TAG_PROBE", "warning", "rpm", "tag capability probe failed; signature metadata unavailable")
	}

	q := makeRPMQuery(tags, true)
	result := a.command(ctx, "rpm", "-qa", "--qf", q.format())
	parsed := parseInventory(ctx, result.Stdout, q)
	// Some old RPM releases lack the JSON formatter. Retry only when the
	// initial query failed or all its records failed to decode, not when a
	// valid query returned a mixture of sound and malformed records.
	if ctx.Err() == nil && !result.Truncated &&
		(executionError(result) != nil || (parsed.bad > 0 && len(parsed.packages) == 0)) {
		q = makeRPMQuery(tags, false)
		result = a.command(ctx, "rpm", "-qa", "--qf", q.format())
		parsed = parseInventory(ctx, result.Stdout, q)
		a.finding("RPM_QUERY_FALLBACK", "info", "rpm", "used legacy text query format; embedded tab/newline metadata may require review")
	}
	a.inventory = parsed.packages
	if err := executionError(result); err != nil {
		a.status("packages", "failed", err.Error())
		a.finding("RPM_QUERY_FAILED", "error", "rpm", "inventory query did not complete successfully: "+err.Error())
		return
	}
	if parsed.bad > 0 || strings.TrimSpace(result.Stderr) != "" {
		a.status("packages", "partial", fmt.Sprintf("%d malformed record(s); command diagnostics: %t", parsed.bad, strings.TrimSpace(result.Stderr) != ""))
		if strings.TrimSpace(result.Stderr) != "" {
			a.finding("RPM_QUERY_DIAGNOSTIC", "warning", "rpm", "RPM emitted diagnostics; cannot establish inventory completeness")
		}
		for _, message := range parsed.errors {
			a.finding("PARSE_PACKAGE", "warning", "rpm", message)
		}
		a.finding("INVENTORY_INCOMPLETE", "error", "rpm", "incomplete inventory; fingerprint and baseline operations disabled")
		return
	}
	a.status("packages", "complete", fmt.Sprintf("%d complete package records", len(a.inventory)))
}

func (a *Auditor) auditPackages(ctx context.Context) {
	for _, p := range a.inventory {
		if ctx.Err() != nil {
			return
		}
		subject := packageNEVRA(p)
		if p.Name == "gpg-pubkey" {
			continue
		}
		if missing(p.Vendor) {
			a.finding("NO_VENDOR", "info", subject, "vendor metadata unavailable")
		}
		if missing(p.License) {
			a.finding("NO_LICENSE", "info", subject, "license metadata unavailable")
		}
		if len(p.SignatureTags) == 0 {
			a.finding("NO_SIGNATURE_METADATA", "info", subject,
				"no installed-header signature metadata observed; not proof of an unsigned package")
		}
		if p.Size < 0 {
			a.finding("NEGATIVE_SIZE", "warning", subject, "negative installed size")
		}
		if p.InstallTime > a.now.Add(24*time.Hour).Unix() {
			a.finding("FUTURE_INSTALL", "warning", subject, "install timestamp is in the future")
		}
		if p.BuildTime > a.now.Add(24*time.Hour).Unix() {
			a.finding("FUTURE_BUILD", "warning", subject, "build timestamp is in the future")
		}
		if missing(p.SourceRPM) && p.Arch != "noarch" {
			a.finding("SOURCE_RPM", "info", subject, "source RPM metadata absent")
		}
	}
}
