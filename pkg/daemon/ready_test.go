package daemon

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/k8snetworkplumbingwg/linuxptp-daemon/pkg/alias"
	"github.com/stretchr/testify/require"
)

func TestPortAliasesHandler(t *testing.T) {
	alias.ClearAliases()
	t.Cleanup(alias.ClearAliases)
	alias.SetAlias("ens1f0", "ptp0")

	w := httptest.NewRecorder()
	portAliasesHandler{}.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/port-aliases", nil))

	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" || w.Body.String() != "{\"ens1f0\":\"ptp0\"}\n" {
		t.Fatalf("unexpected response: status=%d content-type=%q body=%q", w.Code, w.Header().Get("Content-Type"), w.Body.String())
	}
}

func TestInheritedReadyServer(t *testing.T) {
	if os.Getenv("PTP_TEST_READY_WORKER") == "1" {
		StartReadyServer("", &ReadyTracker{})
		select {}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := listener.Addr().String()
	file, err := listener.(*net.TCPListener).File()
	require.NoError(t, err)
	_ = listener.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestInheritedReadyServer$")
	cmd.Env = append(os.Environ(), "PTP_SUPERVISED=1", "PTP_TEST_READY_WORKER=1")
	cmd.ExtraFiles = []*os.File{file}
	err = cmd.Start()
	_ = file.Close()
	require.NoError(t, err)
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	client := &http.Client{Timeout: 100 * time.Millisecond}
	require.Eventually(t, func() bool {
		resp, err := client.Get("http://" + addr + "/ready")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		return resp.StatusCode == http.StatusServiceUnavailable
	}, 5*time.Second, 10*time.Millisecond)
}
