package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

const (
	reloadExitCode = 75
	shutdownGrace  = 30 * time.Second
)

func main() {
	executable, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	listener, err := net.Listen("tcp", ":8081")
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT)
	defer stop()
	if err := supervise(ctx, listener, filepath.Join(filepath.Dir(executable), "ptp-worker"), os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

func supervise(ctx context.Context, listener net.Listener, executable string, args []string) error {
	internal, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	addr := internal.Addr().String()
	listenerFile, err := internal.(*net.TCPListener).File()
	internal.Close()
	if err != nil {
		return err
	}
	defer listenerFile.Close()
	target, _ := url.Parse("http://" + addr)
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = &http.Transport{DisableKeepAlives: true}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		http.Error(w, "PTP worker unavailable", http.StatusServiceUnavailable)
	}
	server := &http.Server{Handler: http.TimeoutHandler(proxy, time.Second, "PTP worker unavailable"), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()

	backoff := time.Second
	for ctx.Err() == nil {
		cmd := exec.Command(executable, args...)
		cmd.Env = append(os.Environ(), "PTP_SUPERVISED=1")
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		cmd.ExtraFiles = []*os.File{listenerFile}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			return err
		}
		finished := make(chan error, 1)
		go func() { finished <- cmd.Wait() }()
		var exitErr error
		select {
		case exitErr = <-finished:
		case <-ctx.Done():
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
			select {
			case exitErr = <-finished:
			case <-time.After(shutdownGrace):
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				exitErr = <-finished
			}
		}
		if err := cleanupGroup(cmd.Process.Pid); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
		if exitErr == nil {
			for _, arg := range args {
				if arg == "-h" || arg == "--help" || arg == "-help" {
					return nil
				}
			}
			exitErr = errors.New("worker exited")
		}
		var status *exec.ExitError
		if errors.As(exitErr, &status) && status.ExitCode() == reloadExitCode {
			backoff = time.Second
			continue
		}
		if status != nil && status.ExitCode() == 2 {
			return fmt.Errorf("PTP worker: %w", exitErr)
		}
		log.Printf("PTP worker exited unexpectedly: %v", exitErr)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		backoff = min(2*backoff, 30*time.Second)
	}
	return nil
}

// shortcut: detached descendants escape the process group; use a cgroup before production.
// cleanupGroup also reaps descendants adopted by the supervisor when it is PID 1.
func cleanupGroup(pid int) error {
	_ = syscall.Kill(-pid, syscall.SIGTERM)
	deadline := time.Now().Add(shutdownGrace)
	killed := false
	for {
		var status syscall.WaitStatus
		for {
			reaped, _ := syscall.Wait4(-pid, &status, syscall.WNOHANG, nil)
			if reaped <= 0 {
				break
			}
		}
		err := syscall.Kill(-pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		if err != nil && !errors.Is(err, syscall.EPERM) {
			return err
		}
		if time.Now().After(deadline) {
			if killed {
				return fmt.Errorf("PTP process group %d did not exit", pid)
			}
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			killed = true
			deadline = time.Now().Add(shutdownGrace)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
