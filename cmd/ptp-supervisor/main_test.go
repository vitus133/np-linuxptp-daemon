package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSupervisorWorker(t *testing.T) {
	if os.Getenv("PTP_TEST_WORKER") != "1" {
		return
	}
	file := os.NewFile(3, "readiness")
	listener, err := net.FileListener(file)
	_ = file.Close()
	if err != nil {
		os.Exit(1)
	}
	var ready atomic.Bool
	ready.Store(true)
	mux := http.NewServeMux()
	mux.HandleFunc("/ready", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	go func() { _ = http.Serve(listener, mux) }()
	child := exec.Command("/bin/sleep", "120")
	if err := child.Start(); err != nil {
		os.Exit(1)
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGUSR1, syscall.SIGUSR2)
	marker := filepath.Join(os.Getenv("PTP_TEST_DIR"), fmt.Sprintf("worker-%d", os.Getpid()))
	if err := os.WriteFile(marker, []byte(strconv.Itoa(child.Process.Pid)), 0o600); err != nil {
		os.Exit(1)
	}
	sig := <-signals
	ready.Store(false)
	time.Sleep(300 * time.Millisecond)
	if sig == syscall.SIGUSR2 {
		os.Exit(1)
	}
	_ = child.Process.Signal(syscall.SIGTERM)
	_ = child.Wait()
	os.Exit(reloadExitCode)
}

func TestSupervisorRestartsWorkerAndReportsReadiness(t *testing.T) {
	t.Setenv("PTP_TEST_WORKER", "1")
	dir := t.TempDir()
	t.Setenv("PTP_TEST_DIR", dir)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- supervise(ctx, listener, os.Args[0], []string{"-test.run=^TestSupervisorWorker$"}) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("supervisor shutdown: %v", err)
			}
		case <-time.After(20 * time.Second):
			t.Error("supervisor did not stop")
		}
	})
	client := &http.Client{Timeout: 2 * time.Second}
	status := func() int {
		resp, err := client.Get("http://" + listener.Addr().String() + "/ready")
		if err != nil {
			return 0
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	workers := func() map[int]int {
		entries, _ := os.ReadDir(dir)
		found := make(map[int]int)
		for _, entry := range entries {
			pid, err := strconv.Atoi(strings.TrimPrefix(entry.Name(), "worker-"))
			if err != nil {
				continue
			}
			data, _ := os.ReadFile(filepath.Join(dir, entry.Name()))
			child, err := strconv.Atoi(string(data))
			if err != nil || child <= 0 {
				continue
			}
			found[pid] = child
		}
		return found
	}
	require.Eventually(t, func() bool { return status() == http.StatusOK && len(workers()) == 1 }, 5*time.Second, 10*time.Millisecond)
	var oldPID, oldChild int
	for pid, child := range workers() {
		oldPID, oldChild = pid, child
	}
	require.NoError(t, syscall.Kill(oldPID, syscall.SIGUSR1))
	require.Eventually(t, func() bool { return status() == http.StatusServiceUnavailable }, 3*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool { return len(workers()) >= 2 && status() == http.StatusOK }, 5*time.Second, 10*time.Millisecond)
	require.True(t, errors.Is(syscall.Kill(oldChild, 0), syscall.ESRCH), "old subprocess must exit before the replacement")

	var failedChild int
	for pid, child := range workers() {
		if pid != oldPID {
			failedChild = child
			require.NoError(t, syscall.Kill(pid, syscall.SIGUSR2))
			break
		}
	}
	require.Eventually(t, func() bool { return status() == http.StatusServiceUnavailable }, 3*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool { return len(workers()) >= 3 && status() == http.StatusOK }, 5*time.Second, 10*time.Millisecond)
	require.True(t, errors.Is(syscall.Kill(failedChild, 0), syscall.ESRCH), "orphaned subprocess must not survive a worker failure")
}
