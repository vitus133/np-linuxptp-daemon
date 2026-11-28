package daemon

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/k8snetworkplumbingwg/linuxptp-daemon/pkg/clockmgr"
	"github.com/k8snetworkplumbingwg/linuxptp-daemon/pkg/event"
	"github.com/k8snetworkplumbingwg/linuxptp-daemon/pkg/hardwareconfig"
	ptpnetwork "github.com/k8snetworkplumbingwg/linuxptp-daemon/pkg/network"
	"github.com/k8snetworkplumbingwg/linuxptp-daemon/pkg/process"
	ptpv1 "github.com/k8snetworkplumbingwg/ptp-operator/api/v1"
	ptpv2alpha1 "github.com/k8snetworkplumbingwg/ptp-operator/api/v2alpha1"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestSupervisedBootstrapCoalescesInitialChanges(t *testing.T) {
	updates := &LinuxPTPConfUpdate{UpdateCh: make(chan bool, 10)}
	updates.EnableSupervisor()
	require.NoError(t, updates.UpdateConfig([]byte("[]"), false))
	out := make(chan event.Event, 10)
	cm := clockmgr.Init("test", out, nil, nil, nil, nil)
	pm := &ProcessManager{eventsIn: make(chan event.Event, 10), eventsOut: out, clockMgr: cm, statsIn: cm.StatsUpdatesCh()}
	dn := NewDaemonForTests(&ReadyTracker{}, pm)
	dn.ptpUpdate = updates
	dn.bootstrapDone = make(chan struct{})
	dn.interfaceResolver = ptpnetwork.NewInterfaceResolver()
	configs := []ptpv1.HwConfig{}
	refresh := false
	dn.hwconfigs, dn.refreshNodePtpDevice = &configs, &refresh
	pm.daemon = dn
	originalPrefix := configPrefix
	configPrefix = t.TempDir()
	t.Cleanup(func() {
		configPrefix = originalPrefix
		dn.cancel()
		if pm.eventsDone != nil {
			<-pm.eventsDone
		}
	})

	dn.PrepareSupervisedHardware()
	require.NoError(t, updates.TriggerRestartForHardwareChange())
	stable, err := dn.StartSupervisedIfStable()
	require.NoError(t, err)
	require.False(t, stable, "initial hardware reconciliation must be included before starting")

	dn.PrepareSupervisedHardware()
	require.NoError(t, updates.UpdateConfig([]byte(`[{"name":"new"}]`), false))
	stable, err = dn.StartSupervisedIfStable()
	require.NoError(t, err)
	require.False(t, stable, "profile changes during reconciliation must not be discarded")

	require.NoError(t, updates.UpdateConfig([]byte("[]"), false))
	dn.PrepareSupervisedHardware()
	stable, err = dn.StartSupervisedIfStable()
	require.NoError(t, err)
	require.True(t, stable)
	require.Empty(t, updates.UpdateCh, "startup notifications must not restart the first run")
	select {
	case <-dn.bootstrapDone:
	default:
		t.Fatal("worker was not released after initial reconciliation")
	}
	require.NoError(t, updates.TriggerRestartForHardwareChange())
	require.Len(t, updates.UpdateCh, 1, "later hardware changes must request a new run")
}

func TestSupervisedResetRemovedHardwareForProfileChanges(t *testing.T) {
	hardwareconfig.SetDpllPinsGetter(func() (*hardwareconfig.PinCache, error) { return nil, nil })
	t.Cleanup(hardwareconfig.ResetDpllPinsGetter)
	oldName, newName := "config_old", "config_new"
	updates := &LinuxPTPConfUpdate{NodeProfiles: []ptpv1.PtpProfile{{Name: &oldName}}}
	updates.EnableSupervisor()
	dn := NewDaemonForTests(&ReadyTracker{}, &ProcessManager{})
	t.Cleanup(dn.cancel)
	dn.ptpUpdate = updates
	old := ptpv2alpha1.HardwareConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "old-hardware"},
		Spec: ptpv2alpha1.HardwareConfigSpec{
			RelatedPtpProfileName: "old",
			Profile:               ptpv2alpha1.HardwareProfile{ClockChain: &ptpv2alpha1.ClockChain{}},
		},
	}
	require.NoError(t, dn.UpdateHardwareConfig([]ptpv2alpha1.HardwareConfig{old}))
	errPins := errors.New("reset requested")
	hardwareconfig.SetDpllPinsGetter(func() (*hardwareconfig.PinCache, error) { return nil, errPins })
	require.NoError(t, dn.resetRemovedHardware(), "hardware for an active profile must be retained")
	updates.NodeProfiles = []ptpv1.PtpProfile{{Name: &newName}}
	require.ErrorIs(t, dn.resetRemovedHardware(), errPins, "hardware for a removed profile must be reset")
}

func TestSupervisedUpdateStopsProcessesBeforeReload(t *testing.T) {
	updates := &LinuxPTPConfUpdate{UpdateCh: make(chan bool, 10)}
	updates.EnableSupervisor()
	in, out := make(chan event.Event, 10), make(chan event.Event, 10)
	cm := clockmgr.Init("test", out, nil, nil, nil, nil)
	p := newTestPtpProcess(NewMockCmd(), in)
	chronyd := newTestPtpProcess(NewMockCmd(), in)
	chronyd.name = event.ChronydProcessName
	pm := &ProcessManager{process: []process.Process{p, &chronydProcess{ptpProcess: chronyd}}, eventsIn: in, eventsOut: out, clockMgr: cm, statsIn: cm.StatsUpdatesCh()}
	tracker := &ReadyTracker{}
	dn := NewDaemonForTests(tracker, pm)
	dn.ptpUpdate = updates
	dn.stopCh = make(chan struct{})
	dn.bootstrapDone = make(chan struct{})
	close(dn.bootstrapDone)
	pm.daemon, p.dn, chronyd.dn = dn, dn, dn
	tracker.setConfig(true)
	p.hasCollectedMetrics.Store(true)
	pm.StartProcesses(dn.ctx)
	require.Eventually(t, func() bool { return p.State() == process.Running && chronyd.State() == process.Running }, time.Second, time.Millisecond)
	ready, _ := tracker.Ready()
	require.True(t, ready)

	result := make(chan int, 1)
	go func() { result <- dn.Run(context.Background()) }()
	require.NoError(t, updates.TriggerRestartForHardwareChange())
	select {
	case code := <-result:
		require.Equal(t, supervisorReloadExitCode, code)
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not exit for a configuration change")
	}
	require.Equal(t, process.Stopped, p.State())
	require.Equal(t, process.Stopped, chronyd.State(), "embedded chronyd process must also finish before reload")
	ready, _ = tracker.Ready()
	require.False(t, ready, "readiness must drop during a profile change")
}
