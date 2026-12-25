// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxCommandStdout = 64 * 1024 * 1024
	maxCommandStderr = 256 * 1024
)

type Execution struct {
	Stdout, Stderr           string
	StdoutBytes, StderrBytes int64
	ExitCode                 int
	Truncated                bool
	Err                      error
	Duration                 time.Duration
}

type Runner interface {
	LookPath(name string) (string, error)
	Run(ctx context.Context, name string, args ...string) Execution
}

type ExecRunner struct{}

func (ExecRunner) LookPath(name string) (string, error) {
	return exec.LookPath(name)
}

// capBuffer continues draining the child while keeping memory bounded.
// A truncated stdout is not parsed as a valid complete inventory.
type capBuffer struct {
	buffer    bytes.Buffer
	limit     int
	count     int64
	truncated bool
}

func (b *capBuffer) Write(p []byte) (int, error) {
	b.count += int64(len(p))
	remaining := b.limit - b.buffer.Len()
	if remaining < len(p) {
		b.truncated = true
		if remaining > 0 {
			_, _ = b.buffer.Write(p[:remaining])
		}
	} else {
		_, _ = b.buffer.Write(p)
	}
	return len(p), nil
}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) Execution {
	start := time.Now()
	cmd := exec.CommandContext(ctx, name, args...)
	// No shell, no interpolation of package text or paths into a command.
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C", "TZ=UTC")
	cmd.WaitDelay = 2 * time.Second
	stdout := capBuffer{limit: maxCommandStdout}
	stderr := capBuffer{limit: maxCommandStderr}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		code = -1
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		}
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return Execution{
		Stdout: stdout.buffer.String(), Stderr: stderr.buffer.String(),
		StdoutBytes: stdout.count, StderrBytes: stderr.count,
		ExitCode: code, Truncated: stdout.truncated || stderr.truncated,
		Err: err, Duration: time.Since(start),
	}
}

func excerpt(s string, n int) string {
	s = strings.ToValidUTF8(s, "�")
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s + "…"
}

func (a *Auditor) command(ctx context.Context, name string, args ...string) Execution {
	result := a.Runner.Run(ctx, name, args...)
	// Do not retain raw package, DNF history, or repo command output by
	// default. Diagnostics may contain system-specific metadata.
	entry := CommandResult{
		Name:     name + " " + strings.Join(args, " "),
		ExitCode: result.ExitCode, DurationMS: result.Duration.Milliseconds(),
		StdoutBytes: result.StdoutBytes, StderrBytes: result.StderrBytes,
		OutputTruncated: result.Truncated,
	}
	if result.Err != nil {
		entry.Error = result.Err.Error()
	}
	if a.Opt.Diagnostics {
		entry.Output = excerpt(result.Stdout, 2000)
		entry.Stderr = excerpt(result.Stderr, 2000)
	}
	a.Report.Commands = append(a.Report.Commands, entry)
	return result
}

func executionError(r Execution) error {
	if r.Truncated {
		return fmt.Errorf("command output exceeded the capture limit")
	}
	if r.Err != nil {
		return r.Err
	}
	if r.ExitCode != 0 {
		return fmt.Errorf("exit status %d", r.ExitCode)
	}
	return nil
}
