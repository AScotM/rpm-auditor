// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bufio"
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// URLs in reports are administrative evidence, not connections. Remove
// userinfo and query strings to avoid copying credentials into reports.
func redactURL(value string) string {
	u, err := url.Parse(value)
	if err != nil || u.Scheme == "" {
		return value
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func redactURLList(value string) string {
	parts := strings.Fields(value)
	for i, part := range parts {
		parts[i] = redactURL(part)
	}
	return strings.Join(parts, " ")
}

func parseBoolean(value string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "yes", "true", "on":
		return true, true
	case "0", "no", "false", "off":
		return false, true
	default:
		return false, false
	}
}

type repoIssue struct {
	code, subject, message string
}

// This parser records declared .repo settings only, not the fully resolved
// DNF configuration, inherited main settings or DNF5 override directories.
func parseRepoFile(ctx context.Context, path string) ([]Repository, []repoIssue, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	repos := []Repository{}
	issues := []repoIssue{}
	var current *Repository
	lastKey := ""
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), maxRecordBytes)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return repos, issues, err
		}
		raw := scanner.Text()
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			if current != nil {
				repos = append(repos, *current)
			}
			current = &Repository{ID: strings.TrimSpace(line[1 : len(line)-1]), File: path, Enabled: true}
			lastKey = ""
			continue
		}
		if current == nil {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		// INI continuations for list/URL values can themselves contain '='
		// (for example URLs with query strings). Prefer an indented continuation
		// unless the line starts with a recognized setting key.
		if len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t') && isListKey(lastKey) &&
			(!found || !isOptionName(strings.TrimSpace(key))) {
			appendRepoValue(current, lastKey, line)
			continue
		}
		if !found {
			issues = append(issues, repoIssue{"REPO_PARSE", current.ID, "unrecognized repository line"})
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		lastKey = key
		switch key {
		case "name":
			current.Name = value
		case "enabled":
			if enabled, valid := parseBoolean(value); valid {
				current.Enabled = enabled
			} else {
				issues = append(issues, repoIssue{"REPO_BOOLEAN", current.ID, "invalid enabled value; enabled state is uncertain"})
			}
		case "baseurl":
			current.BaseURL = redactURLList(value)
		case "metalink":
			current.Metalink = redactURLList(value)
		case "mirrorlist":
			current.Mirrorlist = redactURLList(value)
		case "gpgcheck":
			current.GPGCheck = value
		case "pkg_gpgcheck":
			current.PkgGPGCheck = value
		case "repo_gpgcheck":
			current.RepoGPGCheck = value
		case "gpgkey":
			current.GPGKey = redactURLList(value)
		case "module_hotfixes":
			current.ModuleHotfixes = value
		case "priority":
			current.Priority = value
		case "exclude", "excludepkgs":
			current.Exclude = value
		}
	}
	if current != nil {
		repos = append(repos, *current)
	}
	return repos, issues, scanner.Err()
}

func isListKey(key string) bool {
	switch key {
	case "baseurl", "metalink", "mirrorlist", "gpgkey", "exclude", "excludepkgs":
		return true
	}
	return false
}

func isOptionName(key string) bool {
	if key == "" {
		return false
	}
	for _, c := range key {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func appendRepoValue(r *Repository, key, value string) {
	switch key {
	case "baseurl":
		r.BaseURL = strings.TrimSpace(r.BaseURL + " " + redactURLList(value))
	case "metalink":
		r.Metalink = strings.TrimSpace(r.Metalink + " " + redactURLList(value))
	case "mirrorlist":
		r.Mirrorlist = strings.TrimSpace(r.Mirrorlist + " " + redactURLList(value))
	case "gpgkey":
		r.GPGKey = strings.TrimSpace(r.GPGKey + " " + redactURLList(value))
	case "exclude", "excludepkgs":
		r.Exclude = strings.TrimSpace(r.Exclude + " " + value)
	}
}

func openRegular(path string) (*os.File, error) {
	// Avoid opening special devices or FIFOs as configuration/log inputs.
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	return os.Open(path)
}

func (a *Auditor) collectRepos(ctx context.Context) {
	entries, err := os.ReadDir(a.Opt.RepoDir)
	if err != nil {
		a.status("repositories", "unavailable", "repository directory could not be read")
		a.finding("REPO_DIR", "warning", a.Opt.RepoDir, err.Error())
		return
	}
	partial := false
	for _, entry := range entries {
		if ctx.Err() != nil {
			partial = true
			break
		}
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".repo") {
			continue
		}
		path := filepath.Join(a.Opt.RepoDir, entry.Name())
		repos, issues, err := parseRepoFile(ctx, path)
		a.Report.Repositories = append(a.Report.Repositories, repos...)
		for _, issue := range issues {
			a.finding(issue.code, "warning", issue.subject, issue.message)
		}
		if err != nil {
			partial = true
			a.finding("REPO_READ", "warning", path, err.Error())
		}
	}
	state := "complete"
	if partial {
		state = "partial"
	}
	a.status("repositories", state, "declared settings only; inheritance and DNF override layers are not resolved")
}

func (a *Auditor) auditRepos() {
	seen := map[string]bool{}
	for _, r := range a.Report.Repositories {
		if r.ID == "" {
			a.finding("REPO_EMPTY_ID", "warning", r.File, "empty repository section ID")
		}
		if seen[r.ID] {
			a.finding("REPO_DUPLICATE_ID", "warning", r.ID, "duplicate repository ID across declared sections")
		}
		seen[r.ID] = true
		if !r.Enabled {
			continue
		}
		if r.BaseURL == "" && r.Metalink == "" && r.Mirrorlist == "" {
			a.finding("REPO_NO_URL", "warning", r.ID, "enabled section has no declared source URL")
		}
		// DNF5 uses pkg_gpgcheck; the legacy key is still inventoried.
		for _, check := range []struct{ key, value string }{
			{"gpgcheck", r.GPGCheck}, {"pkg_gpgcheck", r.PkgGPGCheck},
			{"repo_gpgcheck", r.RepoGPGCheck},
		} {
			if check.value == "" {
				continue
			}
			enabled, valid := parseBoolean(check.value)
			if !valid {
				a.finding("REPO_BOOLEAN", "warning", r.ID, "invalid "+check.key+" setting")
				continue
			}
			if !enabled {
				level, code := "warning", "REPO_GPG_DISABLED"
				if check.key == "repo_gpgcheck" {
					level, code = "info", "REPO_METADATA_GPG"
				}
				a.finding(code, level, r.ID, check.key+" explicitly disabled in this section; effective policy may differ")
			}
		}
		if r.GPGCheck != "" && r.PkgGPGCheck != "" {
			old, validOld := parseBoolean(r.GPGCheck)
			modern, validModern := parseBoolean(r.PkgGPGCheck)
			if validOld && validModern && old != modern {
				a.finding("REPO_GPG_CONFLICT", "warning", r.ID, "legacy and modern package signature settings conflict")
			}
		}
		if r.GPGCheck == "" && r.PkgGPGCheck == "" {
			a.finding("REPO_GPG_INHERITED", "info", r.ID, "package signature policy is not declared in this section")
		}
		for _, value := range []string{r.BaseURL, r.Metalink, r.Mirrorlist} {
			for _, entry := range strings.Fields(value) {
				if strings.HasPrefix(strings.ToLower(entry), "http://") {
					a.finding("REPO_HTTP", "info", r.ID, "plain HTTP source declared; assess transport and signature policy")
				}
			}
		}
		if r.GPGKey == "" {
			a.finding("REPO_KEY_UNSPECIFIED", "info", r.ID, "no declared gpgkey; inherited settings may apply")
		}
		if r.Exclude != "" {
			a.finding("REPO_EXCLUDES", "info", r.ID, "repository excludes: "+excerpt(r.Exclude, 160))
		}
	}
}
