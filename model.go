// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"sort"
	"time"
)

const version = "2.0.0"

type Package struct {
	Name           string   `json:"name"`
	Epoch          string   `json:"epoch"`
	Version        string   `json:"version"`
	Release        string   `json:"release"`
	Arch           string   `json:"arch"`
	InstallTime    int64    `json:"install_time"`
	Size           int64    `json:"size_bytes"`
	Vendor         string   `json:"vendor"`
	Packager       string   `json:"packager"`
	License        string   `json:"license"`
	URL            string   `json:"url"`
	Summary        string   `json:"summary"`
	Signature      string   `json:"signature"`
	SignatureTags  []string `json:"signature_tags,omitempty"`
	SignatureCount int      `json:"openpgp_signature_count,omitempty"`
	SourceRPM      string   `json:"source_rpm"`
	BuildTime      int64    `json:"build_time"`
	Group          string   `json:"group"`
	Categories     []string `json:"categories,omitempty"`
}

type Repository struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Enabled        bool   `json:"enabled"`
	File           string `json:"file"`
	BaseURL        string `json:"baseurl,omitempty"`
	Metalink       string `json:"metalink,omitempty"`
	Mirrorlist     string `json:"mirrorlist,omitempty"`
	GPGCheck       string `json:"gpgcheck,omitempty"`
	PkgGPGCheck    string `json:"pkg_gpgcheck,omitempty"`
	RepoGPGCheck   string `json:"repo_gpgcheck,omitempty"`
	GPGKey         string `json:"gpgkey,omitempty"`
	ModuleHotfixes string `json:"module_hotfixes,omitempty"`
	Priority       string `json:"priority,omitempty"`
	Exclude        string `json:"exclude,omitempty"`
}

type Transaction struct {
	Time          string `json:"time"`
	Action        string `json:"action"`
	Package       string `json:"package"`
	Source        string `json:"source"`
	TransactionID int64  `json:"transaction_id,omitempty"`
	Status        string `json:"status,omitempty"`
	Reason        string `json:"reason,omitempty"`
	Repository    string `json:"repository,omitempty"`
}

type Finding struct {
	Code    string `json:"code"`
	Level   string `json:"level"`
	Subject string `json:"subject"`
	Message string `json:"message"`
}

type CommandResult struct {
	Name            string `json:"name"`
	ExitCode        int    `json:"exit_code"`
	DurationMS      int64  `json:"duration_ms"`
	StdoutBytes     int64  `json:"stdout_bytes"`
	StderrBytes     int64  `json:"stderr_bytes"`
	OutputTruncated bool   `json:"output_truncated,omitempty"`
	Output          string `json:"output,omitempty"`
	Stderr          string `json:"stderr,omitempty"`
	Error           string `json:"error,omitempty"`
}

type SystemInfo struct {
	Hostname     string            `json:"hostname"`
	OSRelease    map[string]string `json:"os_release"`
	Kernel       string            `json:"kernel"`
	RPMVersion   string            `json:"rpm_version"`
	DNFVersion   string            `json:"dnf_version"`
	DNFCommand   string            `json:"dnf_command,omitempty"`
	Architecture string            `json:"architecture"`
}

type SourceStatus struct {
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

type VerificationRecord struct {
	Flags      string   `json:"flags,omitempty"`
	Attributes string   `json:"attributes,omitempty"`
	Path       string   `json:"path,omitempty"`
	Tests      []string `json:"tests,omitempty"`
	Missing    bool     `json:"missing,omitempty"`
	Unparsed   string   `json:"unparsed,omitempty"`
	Level      string   `json:"level"`
}

type Report struct {
	Schema               int                     `json:"schema"`
	Version              string                  `json:"version"`
	GeneratedAt          string                  `json:"generated_at"`
	System               SystemInfo              `json:"system"`
	Packages             []Package               `json:"packages"`
	Repositories         []Repository            `json:"repositories"`
	Transactions         []Transaction           `json:"transactions"`
	Verification         []VerificationRecord    `json:"verification,omitempty"`
	Findings             []Finding               `json:"findings"`
	Commands             []CommandResult         `json:"commands"`
	Collect              map[string]SourceStatus `json:"collection"`
	Summary              Summary                 `json:"summary"`
	Fingerprint          string                  `json:"inventory_fingerprint,omitempty"`
	FingerprintAlgorithm string                  `json:"fingerprint_algorithm,omitempty"`
	BaselineDiff         *BaselineDiff           `json:"baseline_diff,omitempty"`
}

type Summary struct {
	Packages                    int            `json:"packages"`
	InventoryPackages           int            `json:"inventory_packages"`
	Repositories                int            `json:"repositories"`
	EnabledRepos                int            `json:"enabled_repositories"`
	Transactions                int            `json:"transactions"`
	VerificationRecords         int            `json:"verification_records"`
	RetainedVerificationRecords int            `json:"retained_verification_records"`
	Findings                    int            `json:"findings"`
	RetainedFindings            int            `json:"retained_findings"`
	OmittedFindings             int            `json:"omitted_findings"`
	WarningCount                int            `json:"warnings"`
	ErrorCount                  int            `json:"errors"`
	InfoCount                   int            `json:"information"`
	TotalInstalledBytes         int64          `json:"total_installed_bytes"`
	ByArch                      map[string]int `json:"by_arch"`
	ByVendor                    map[string]int `json:"by_vendor"`
	ByCategory                  map[string]int `json:"by_category"`
}

type Options struct {
	Format, Output, PackageFilter, VendorFilter, CategoryFilter, LevelFilter string
	RepoDir, DNFLog, HistorySource, Compare, SaveBaseline                    string
	Timeout                                                                  time.Duration
	MaxTransactions, MaxFindings, HistoryDepth                               int
	Verify, CheckUpdates, DNFHistory, IncludePackages, IncludeRepos          bool
	IncludeTransactions, Quiet, Strict, Diagnostics                          bool
}

type Auditor struct {
	Opt       Options
	Report    Report
	Runner    Runner
	inventory []Package
	now       time.Time
}

// The filter and presentation cap never change the audit's actual severity
// totals. Retain the highest-severity records first, even if info arrived early.
func severityRank(level string) int {
	switch level {
	case "error":
		return 3
	case "warning":
		return 2
	default:
		return 1
	}
}

func (a *Auditor) finding(code, level, subject, message string) {
	s := &a.Report.Summary
	s.Findings++
	switch level {
	case "error":
		s.ErrorCount++
	case "warning":
		s.WarningCount++
	default:
		s.InfoCount++
	}
	if a.Opt.LevelFilter != "" && a.Opt.LevelFilter != level {
		return
	}
	if a.Opt.MaxFindings <= 0 {
		return
	}
	f := Finding{Code: code, Level: level, Subject: subject, Message: message}
	if len(a.Report.Findings) < a.Opt.MaxFindings {
		a.Report.Findings = append(a.Report.Findings, f)
		return
	}
	// The output cap is bounded. Evict the last lower-severity record.
	lowest := severityRank(level)
	index := -1
	for i, old := range a.Report.Findings {
		rank := severityRank(old.Level)
		if rank < lowest {
			lowest = rank
			index = i
		} else if index >= 0 && rank == lowest {
			index = i
		}
	}
	if index >= 0 {
		a.Report.Findings[index] = f
	}
}

func (a *Auditor) status(source, state, detail string) {
	a.Report.Collect[source] = SourceStatus{State: state, Detail: detail}
}

func (a *Auditor) finalize() {
	sort.Slice(a.inventory, func(i, j int) bool {
		return packageIdentity(a.inventory[i]) < packageIdentity(a.inventory[j])
	})
	a.Report.Packages = []Package{}
	for _, p := range a.inventory {
		if containsFold(p.Name, a.Opt.PackageFilter) && containsFold(p.Vendor, a.Opt.VendorFilter) &&
			matchesCategory(p.Categories, a.Opt.CategoryFilter) {
			a.Report.Packages = append(a.Report.Packages, p)
		}
	}
	sort.Slice(a.Report.Repositories, func(i, j int) bool {
		if a.Report.Repositories[i].ID == a.Report.Repositories[j].ID {
			return a.Report.Repositories[i].File < a.Report.Repositories[j].File
		}
		return a.Report.Repositories[i].ID < a.Report.Repositories[j].ID
	})
	sort.SliceStable(a.Report.Findings, func(i, j int) bool {
		p, q := a.Report.Findings[i], a.Report.Findings[j]
		if p.Level != q.Level {
			return severityRank(p.Level) > severityRank(q.Level)
		}
		if p.Code != q.Code {
			return p.Code < q.Code
		}
		return p.Subject < q.Subject
	})

	s := &a.Report.Summary
	s.Packages = len(a.Report.Packages)
	s.InventoryPackages = len(a.inventory)
	s.Repositories = len(a.Report.Repositories)
	s.Transactions = len(a.Report.Transactions)
	s.RetainedVerificationRecords = len(a.Report.Verification)
	s.RetainedFindings = len(a.Report.Findings)
	s.OmittedFindings = s.Findings - s.RetainedFindings
	s.ByArch = map[string]int{}
	s.ByVendor = map[string]int{}
	s.ByCategory = map[string]int{}
	// Inventory-level aggregates deliberately include all collected packages.
	for _, p := range a.inventory {
		s.TotalInstalledBytes += p.Size
		s.ByArch[p.Arch]++
		s.ByVendor[p.Vendor]++
		for _, c := range p.Categories {
			s.ByCategory[c]++
		}
	}
	for _, repo := range a.Report.Repositories {
		if repo.Enabled {
			s.EnabledRepos++
		}
	}
	if a.Report.Collect["packages"].State == "complete" {
		a.Report.Fingerprint = inventoryFingerprint(a.inventory)
		a.Report.FingerprintAlgorithm = baselineAlgorithm
	}
}
