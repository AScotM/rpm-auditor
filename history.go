// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type historyListItem struct {
	ID           int64    `json:"id"`
	StartTime    int64    `json:"start_time"`
	EndTime      int64    `json:"end_time"`
	Status       string   `json:"status"`
	AlteredCount int      `json:"altered_count"`
	Actions      []string `json:"actions"`
}

type historyPackage struct {
	NEVRA      string `json:"nevra"`
	Action     string `json:"action"`
	Reason     string `json:"reason"`
	Repository string `json:"repository"`
}

type historyInfoItem struct {
	ID        int64            `json:"id"`
	StartTime int64            `json:"start_time"`
	EndTime   int64            `json:"end_time"`
	Status    string           `json:"status"`
	Packages  []historyPackage `json:"packages"`
}

func decodeHistoryList(output string) ([]historyListItem, error) {
	var list []historyListItem
	if err := json.Unmarshal([]byte(output), &list); err != nil {
		return nil, fmt.Errorf("invalid history-list JSON: %w", err)
	}
	if list == nil {
		return nil, fmt.Errorf("history-list JSON is not an array")
	}
	seen := map[int64]bool{}
	for _, item := range list {
		if item.ID <= 0 || seen[item.ID] {
			return nil, fmt.Errorf("invalid or duplicate history transaction ID")
		}
		seen[item.ID] = true
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID > list[j].ID })
	return list, nil
}

func decodeHistoryInfo(output string, id int64) (historyInfoItem, error) {
	var info []historyInfoItem
	if err := json.Unmarshal([]byte(output), &info); err != nil {
		return historyInfoItem{}, fmt.Errorf("invalid history-info JSON: %w", err)
	}
	if len(info) != 1 || info[0].ID != id {
		return historyInfoItem{}, fmt.Errorf("history-info transaction does not match requested ID")
	}
	return info[0], nil
}

func historyTime(item historyInfoItem) string {
	stamp := item.EndTime
	if stamp <= 0 {
		stamp = item.StartTime
	}
	if stamp <= 0 {
		return ""
	}
	return time.Unix(stamp, 0).UTC().Format(time.RFC3339)
}

// Structured DNF5 history is a local, read-only transaction query. Only
// documented data fields are retained, not command lines or user names.
func (a *Auditor) collectDNF5History(ctx context.Context, tool dnfTool) error {
	listResult := a.command(ctx, tool.name, "history", "list", "--json")
	if err := executionError(listResult); err != nil {
		return err
	}
	list, err := decodeHistoryList(listResult.Stdout)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		a.status("transactions", "complete", "DNF5 structured history is empty")
		return nil
	}
	entries := []Transaction{}
	depth := min(len(list), a.Opt.HistoryDepth)
	for _, item := range list[:depth] {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if len(entries) >= a.Opt.MaxTransactions {
			break
		}
		result := a.command(ctx, tool.name, "history", "info", strconv.FormatInt(item.ID, 10), "--json")
		if err := executionError(result); err != nil {
			return fmt.Errorf("history transaction %d: %w", item.ID, err)
		}
		info, err := decodeHistoryInfo(result.Stdout, item.ID)
		if err != nil {
			return err
		}
		for _, item := range info.Packages {
			if strings.TrimSpace(item.NEVRA) == "" || strings.TrimSpace(item.Action) == "" {
				return fmt.Errorf("history transaction %d has a package without action or NEVRA", info.ID)
			}
			entries = append(entries, Transaction{
				Time: historyTime(info), Action: strings.ToLower(item.Action), Package: item.NEVRA,
				Source: "dnf5 history", TransactionID: info.ID, Status: info.Status,
				Reason: item.Reason, Repository: item.Repository,
			})
			if len(entries) >= a.Opt.MaxTransactions {
				break
			}
		}
	}
	// Retain the newest transaction IDs, then display chronological order
	// by ID; package order inside each transaction remains stable.
	sort.SliceStable(entries, func(i, j int) bool {
		return entries[i].TransactionID < entries[j].TransactionID
	})
	a.Report.Transactions = entries
	a.status("transactions", "complete", fmt.Sprintf("DNF5 structured history; up to %d transaction IDs searched", depth))
	return nil
}

// Log parsing is deliberately anchored and action-colon based, so a line
// such as "DEBUG Command: dnf upgrade --refresh" cannot become a transaction.
// DNF4 log timestamps may use +/-HHMM instead of RFC3339 offsets.
var logPattern = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?:(?:TRACE|DEBUG|SUBDEBUG|INFO|NOTICE|WARNING|WARN|ERROR|CRITICAL)\s+)?(?i:(installed|upgraded|downgraded|erased|removed|reinstalled|install|upgrade|erase|remove|reinstall|downgrade|obsoleted|obsolete)):\s+([^\s,]+)\s*$`)

func normalizeLogTime(value string) string {
	for _, layout := range []string{
		time.RFC3339Nano, "2006-01-02T15:04:05-0700", "2006-01-02 15:04:05-0700",
		"2006-01-02 15:04:05Z07:00",
	} {
		if t, err := time.Parse(layout, value); err == nil {
			return t.UTC().Format(time.RFC3339Nano)
		}
	}
	// A log timestamp without an offset is preserved as written rather than
	// falsely assigning UTC to a local/unknown timezone.
	return value
}

func parseLogLine(line, source string) (Transaction, bool) {
	match := logPattern.FindStringSubmatch(strings.TrimSpace(line))
	if len(match) != 4 {
		return Transaction{}, false
	}
	return Transaction{
		Time: normalizeLogTime(match[1]), Action: strings.ToLower(match[2]),
		Package: match[3], Source: source,
	}, true
}

func readLogTransactions(ctx context.Context, path string, limit int) ([]Transaction, error) {
	if limit <= 0 {
		return []Transaction{}, nil
	}
	file, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	// Ring buffer: O(limit) memory and constant work per matching line.
	ring := make([]Transaction, limit)
	count := 0
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), maxRecordBytes)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if transaction, ok := parseLogLine(scanner.Text(), path); ok {
			ring[count%limit] = transaction
			count++
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	n := min(count, limit)
	start := max(0, count-limit)
	result := make([]Transaction, 0, n)
	for i := 0; i < n; i++ {
		result = append(result, ring[(start+i)%limit])
	}
	return result, nil
}

func (a *Auditor) collectLog(ctx context.Context, tool dnfTool) error {
	paths := []string{a.Opt.DNFLog}
	if a.Opt.DNFLog == "" {
		if tool.modern {
			paths = []string{"/var/log/dnf5.log", "/var/log/dnf.rpm.log", "/var/log/dnf.log"}
		} else {
			paths = []string{"/var/log/dnf.rpm.log", "/var/log/dnf.log", "/var/log/dnf5.log"}
		}
	}
	for _, path := range paths {
		rows, err := readLogTransactions(ctx, path, a.Opt.MaxTransactions)
		if err == nil {
			a.Report.Transactions = rows
			a.status("transactions", "complete", "local log heuristic; only recognized package-action records included")
			return nil
		}
		if ctx.Err() != nil || !os.IsNotExist(err) || a.Opt.DNFLog != "" {
			return err
		}
	}
	return fmt.Errorf("no supported local DNF log found")
}

func (a *Auditor) collectTransactions(ctx context.Context, tool dnfTool) {
	if a.Opt.MaxTransactions == 0 {
		a.status("transactions", "skipped", "maximum transaction records is zero")
		return
	}
	useModern := a.Opt.HistorySource == "dnf5" ||
		(a.Opt.HistorySource == "auto" && a.Opt.DNFLog == "" && tool.modern)
	if useModern {
		if tool.modern {
			if err := a.collectDNF5History(ctx, tool); err == nil {
				return
			} else {
				a.finding("DNF5_HISTORY", "warning", tool.name, "structured history unavailable: "+err.Error())
			}
		} else {
			a.finding("DNF5_HISTORY", "warning", "dnf5", "DNF5 history explicitly requested but DNF5 is unavailable")
		}
		if a.Opt.HistorySource == "dnf5" || ctx.Err() != nil {
			a.status("transactions", "unavailable", "structured history could not be collected")
			return
		}
	}
	if err := a.collectLog(ctx, tool); err != nil {
		level := "info"
		if a.Opt.DNFLog != "" || a.Opt.HistorySource == "log" {
			level = "warning"
		}
		a.status("transactions", "unavailable", err.Error())
		a.finding("DNF_LOG", level, "dnf", "log unavailable: "+err.Error())
	}
}

func (a *Auditor) collectHistorySummary(ctx context.Context, tool dnfTool) {
	// Preserve the original --dnf-history option; modern structured collection
	// is preferred and does not expose command lines. DNF4 receives a bounded
	// statement about availability, not raw transaction text.
	if a.Report.Collect["transactions"].State == "complete" && strings.HasPrefix(a.Report.Collect["transactions"].Detail, "DNF5 structured history") {
		a.status("history", "complete", "structured DNF5 transactions already collected")
		return
	}
	if tool.name == "" {
		a.status("history", "unavailable", "DNF not installed")
		a.finding("HISTORY", "warning", "dnf", "history requested but DNF is unavailable")
		return
	}
	args := []string{"history", "list"}
	if tool.modern {
		args = append(args, "--json")
	}
	result := a.command(ctx, tool.name, args...)
	if err := executionError(result); err != nil {
		a.status("history", "unavailable", err.Error())
		a.finding("HISTORY", "warning", tool.name, "history list unavailable")
		return
	}
	if tool.modern {
		list, err := decodeHistoryList(result.Stdout)
		if err != nil {
			a.status("history", "partial", err.Error())
			a.finding("HISTORY", "warning", tool.name, err.Error())
			return
		}
		a.finding("HISTORY", "info", tool.name, fmt.Sprintf("%d transaction(s) in structured history", len(list)))
	} else {
		a.finding("HISTORY", "info", tool.name, "legacy history list succeeded; use --diagnostics for a bounded raw preview")
	}
	a.status("history", "complete", "history list query completed")
}

var updateNamePattern = regexp.MustCompile(`^[A-Za-z0-9_+.-]+\.[A-Za-z0-9_]+$`)

func (a *Auditor) collectUpdates(ctx context.Context, tool dnfTool) {
	if tool.name == "" {
		a.status("updates", "unavailable", "DNF not installed")
		a.finding("UPDATE_CHECK", "warning", "dnf", "update check requested but DNF is unavailable")
		return
	}
	subcommand := "check-update"
	if tool.modern {
		subcommand = "check-upgrade"
	}
	r := a.command(ctx, tool.name, "-q", subcommand, "--refresh")
	if ctx.Err() != nil || r.Truncated || (r.ExitCode != 0 && r.ExitCode != 100) ||
		(r.Err != nil && r.ExitCode == 0) {
		a.status("updates", "unavailable", "update check did not complete")
		a.finding("UPDATE_CHECK", "warning", tool.name, "update check did not complete successfully")
		return
	}
	if r.ExitCode == 0 {
		a.status("updates", "complete", "DNF reported no available updates")
		a.finding("AVAILABLE_UPDATES", "info", tool.name, "DNF reported no available updates")
		return
	}
	count := 0
	for _, line := range strings.Split(r.Stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && updateNamePattern.MatchString(fields[0]) {
			count++
		}
	}
	a.status("updates", "complete", "DNF reported updates available (exit 100)")
	if count == 0 {
		a.finding("AVAILABLE_UPDATES", "info", tool.name, "updates reported; text format did not yield a reliable entry count")
	} else {
		a.finding("AVAILABLE_UPDATES", "info", tool.name, fmt.Sprintf("updates available; approximately %d parsed entries", count))
	}
}
