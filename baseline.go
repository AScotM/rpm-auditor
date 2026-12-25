// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const baselineAlgorithm = "sha256-nevra-multiset-v2"

type Baseline struct {
	Schema      int       `json:"schema"`
	GeneratedAt string    `json:"generated_at"`
	Scope       string    `json:"scope"`
	Algorithm   string    `json:"fingerprint_algorithm"`
	Fingerprint string    `json:"inventory_fingerprint"`
	Packages    []Package `json:"packages"`
}

type PackageCount struct {
	NEVRA string `json:"nevra"`
	Count int    `json:"count"`
}

type PackageChange struct {
	Name   string `json:"name"`
	Arch   string `json:"arch"`
	Before string `json:"before"`
	After  string `json:"after"`
}

type BaselineDiff struct {
	PreviousFingerprint string          `json:"previous_fingerprint"`
	CurrentFingerprint  string          `json:"current_fingerprint"`
	LegacyBaseline      bool            `json:"legacy_baseline"`
	Added               []PackageCount  `json:"added"`
	Removed             []PackageCount  `json:"removed"`
	Changed             []PackageChange `json:"changed"`
}

func packageNEVRA(p Package) string {
	epoch, err := canonicalEpoch(p.Epoch)
	if err != nil {
		epoch = p.Epoch
	}
	return p.Name + "-" + epoch + ":" + p.Version + "-" + p.Release + "." + p.Arch
}

func packageIdentity(p Package) string {
	epoch, err := canonicalEpoch(p.Epoch)
	if err != nil {
		epoch = p.Epoch
	}
	// Encoding the tuple avoids ambiguities from punctuation in package
	// identities. Hashing sorted tuples preserves install-only multiplicity.
	encoded, _ := json.Marshal([5]string{p.Name, epoch, p.Version, p.Release, p.Arch})
	return string(encoded)
}

func inventoryFingerprint(packages []Package) string {
	keys := make([]string, 0, len(packages))
	for _, p := range packages {
		keys = append(keys, packageIdentity(p))
	}
	sort.Strings(keys)
	hash := sha256.New()
	for _, key := range keys {
		_, _ = io.WriteString(hash, key+"\n")
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func normalizeBaseline(packages []Package) error {
	for i := range packages {
		p := &packages[i]
		epoch, err := canonicalEpoch(p.Epoch)
		if err != nil {
			return fmt.Errorf("baseline record %d: invalid epoch", i+1)
		}
		p.Epoch = epoch
		if p.Name == "gpg-pubkey" && missing(p.Arch) {
			p.Arch = "(none)"
		}
		if missing(p.Name) || missing(p.Version) || missing(p.Release) ||
			(missing(p.Arch) && p.Name != "gpg-pubkey") ||
			strings.ContainsAny(p.Name+p.Version+p.Release+p.Arch, "\x00\r\n\t") {
			return fmt.Errorf("baseline record %d: invalid package identity", i+1)
		}
	}
	return nil
}

func loadBaseline(path string) (Baseline, bool, error) {
	file, err := openRegular(path)
	if err != nil {
		return Baseline{}, false, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxCommandStdout+1))
	if err != nil {
		return Baseline{}, false, err
	}
	if len(data) > maxCommandStdout {
		return Baseline{}, false, fmt.Errorf("baseline exceeds 64 MiB limit")
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return Baseline{}, false, fmt.Errorf("empty baseline file")
	}
	var baseline Baseline
	legacy := data[0] == '['
	if legacy {
		if err := json.Unmarshal(data, &baseline.Packages); err != nil {
			return Baseline{}, false, err
		}
		baseline.Scope = "unknown-legacy"
		baseline.Algorithm = baselineAlgorithm
	} else {
		if err := json.Unmarshal(data, &baseline); err != nil {
			return Baseline{}, false, err
		}
		if baseline.Schema != 2 || baseline.Scope != "full-rpm-inventory" ||
			baseline.Algorithm != baselineAlgorithm || baseline.Fingerprint == "" {
			return Baseline{}, false, fmt.Errorf("unsupported baseline schema, scope or fingerprint algorithm")
		}
	}
	if baseline.Packages == nil {
		return Baseline{}, false, fmt.Errorf("baseline packages must be a JSON array")
	}
	if err := normalizeBaseline(baseline.Packages); err != nil {
		return Baseline{}, false, err
	}
	fingerprint := inventoryFingerprint(baseline.Packages)
	if !legacy && fingerprint != baseline.Fingerprint {
		return Baseline{}, false, fmt.Errorf("baseline inventory fingerprint mismatch")
	}
	baseline.Fingerprint = fingerprint
	return baseline, legacy, nil
}

func saveBaseline(path string, packages []Package, now time.Time) error {
	ordered := append([]Package{}, packages...)
	sort.Slice(ordered, func(i, j int) bool {
		return packageIdentity(ordered[i]) < packageIdentity(ordered[j])
	})
	baseline := Baseline{
		Schema: 2, GeneratedAt: now.UTC().Format(time.RFC3339),
		Scope: "full-rpm-inventory", Algorithm: baselineAlgorithm,
		Fingerprint: inventoryFingerprint(ordered), Packages: ordered,
	}
	return atomicWrite(path, func(w io.Writer) error {
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		return encoder.Encode(baseline)
	})
}

type inventoryGroup map[string][]Package

func groupInventory(packages []Package) inventoryGroup {
	result := inventoryGroup{}
	for _, p := range packages {
		key := p.Name + "\x00" + p.Arch
		result[key] = append(result[key], p)
	}
	return result
}

// Only pair a version change when exactly one old and one current instance
// share the (name, arch) group. Multiple installed kernels or duplicate
// NEVRAs are counted as a multiset; we do not invent an upgrade pairing.
func compareInventories(old, current []Package, legacy bool) BaselineDiff {
	diff := BaselineDiff{
		PreviousFingerprint: inventoryFingerprint(old),
		CurrentFingerprint:  inventoryFingerprint(current),
		LegacyBaseline:      legacy,
		Added:               []PackageCount{}, Removed: []PackageCount{}, Changed: []PackageChange{},
	}
	previous, next := groupInventory(old), groupInventory(current)
	keys := make([]string, 0, len(previous)+len(next))
	seen := map[string]bool{}
	for key := range previous {
		keys = append(keys, key)
		seen[key] = true
	}
	for key := range next {
		if !seen[key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		before, after := previous[key], next[key]
		if len(before) == 1 && len(after) == 1 {
			if packageIdentity(before[0]) != packageIdentity(after[0]) {
				diff.Changed = append(diff.Changed, PackageChange{
					Name: after[0].Name, Arch: after[0].Arch,
					Before: packageNEVRA(before[0]), After: packageNEVRA(after[0]),
				})
			}
			continue
		}
		counts := map[string]int{}
		labels := map[string]string{}
		for _, p := range before {
			id := packageIdentity(p)
			counts[id]--
			labels[id] = packageNEVRA(p)
		}
		for _, p := range after {
			id := packageIdentity(p)
			counts[id]++
			labels[id] = packageNEVRA(p)
		}
		ids := make([]string, 0, len(counts))
		for id := range counts {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			if counts[id] > 0 {
				diff.Added = append(diff.Added, PackageCount{NEVRA: labels[id], Count: counts[id]})
			} else if counts[id] < 0 {
				diff.Removed = append(diff.Removed, PackageCount{NEVRA: labels[id], Count: -counts[id]})
			}
		}
	}
	return diff
}

func (a *Auditor) compareBaseline(path string) error {
	baseline, legacy, err := loadBaseline(path)
	if err != nil {
		return err
	}
	diff := compareInventories(baseline.Packages, a.inventory, legacy)
	a.Report.BaselineDiff = &diff
	if legacy {
		a.finding("BASELINE_LEGACY", "warning", "baseline",
			"legacy JSON array accepted; its original filtering scope cannot be established")
	}
	for _, p := range diff.Added {
		a.finding("BASELINE_ADDED", "info", p.NEVRA, fmt.Sprintf("%d additional installed instance(s)", p.Count))
	}
	for _, p := range diff.Removed {
		a.finding("BASELINE_REMOVED", "info", p.NEVRA, fmt.Sprintf("%d installed instance(s) removed", p.Count))
	}
	for _, p := range diff.Changed {
		a.finding("BASELINE_CHANGED", "info", p.Name+"."+p.Arch, p.Before+" -> "+p.After)
	}
	return nil
}

// Detect overlapping compare, save and report targets before collecting.
// Existing hard links and symlink aliases are recognized as well as paths
// that resolve to the same entry in a symlinked parent directory.
func sameTarget(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	af, ae := filepath.Abs(a)
	bf, be := filepath.Abs(b)
	if ae == nil && be == nil && af == bf {
		return true
	}
	ai, ae := os.Stat(a)
	bi, be := os.Stat(b)
	if ae == nil && be == nil && os.SameFile(ai, bi) {
		return true
	}
	resolve := func(path string) string {
		absolute, err := filepath.Abs(path)
		if err != nil {
			return path
		}
		if resolved, err := filepath.EvalSymlinks(absolute); err == nil {
			return resolved
		}
		if parent, err := filepath.EvalSymlinks(filepath.Dir(absolute)); err == nil {
			return filepath.Join(parent, filepath.Base(absolute))
		}
		return absolute
	}
	return resolve(a) == resolve(b)
}

// Use a private temporary file in the same directory and an atomic rename.
// Existing reports and baselines are never truncated before encoding works.
func atomicWrite(path string, write func(io.Writer) error) error {
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("output target must be an ordinary file (not a symlink or device)")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".rpm-auditor-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err := tmp.Chmod(0600); err != nil {
		return err
	}
	if err := write(tmp); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
