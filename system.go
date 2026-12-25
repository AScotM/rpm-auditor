// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bufio"
	"context"
	"os"
	"runtime"
	"strings"
)

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return strings.TrimSpace(line)
}

func readKeyValues(path string) map[string]string {
	result := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return result
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if ok {
			result[strings.TrimSpace(key)] = strings.Trim(strings.TrimSpace(value), "\"'")
		}
	}
	return result
}

type dnfTool struct {
	name   string
	modern bool
}

func (a *Auditor) collectSystem(ctx context.Context) dnfTool {
	s := &a.Report.System
	s.Hostname, _ = os.Hostname()
	s.OSRelease = readKeyValues("/etc/os-release")
	s.Architecture = runtime.GOARCH
	if _, err := a.Runner.LookPath("uname"); err == nil {
		if r := a.command(ctx, "uname", "-r"); executionError(r) == nil {
			s.Kernel = firstLine(r.Stdout)
		}
		if r := a.command(ctx, "uname", "-m"); executionError(r) == nil {
			s.Architecture = firstLine(r.Stdout)
		}
	}
	if _, err := a.Runner.LookPath("rpm"); err == nil {
		if r := a.command(ctx, "rpm", "--version"); executionError(r) == nil {
			s.RPMVersion = firstLine(r.Stdout)
		}
	}
	tool := dnfTool{}
	for _, name := range []string{"dnf5", "dnf", "dnf4"} {
		if _, err := a.Runner.LookPath(name); err != nil {
			continue
		}
		tool.name = name
		tool.modern = name == "dnf5"
		r := a.command(ctx, name, "--version")
		if executionError(r) == nil {
			s.DNFVersion = firstLine(r.Stdout)
			v := strings.ToLower(r.Stdout)
			if strings.Contains(v, "dnf5") ||
				strings.HasPrefix(strings.TrimSpace(v), "5.") {
				tool.modern = true
			}
		}
		s.DNFCommand = name
		break
	}
	return tool
}
