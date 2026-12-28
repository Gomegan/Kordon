package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"kordon/engine"
	"kordon/internal/anticheat"
	"kordon/internal/autostart"
	"kordon/internal/coexist"
	"kordon/internal/desktop"
	"kordon/internal/dns"
	"kordon/internal/l3engine"
	"kordon/internal/logbuf"
	"kordon/internal/netif"
	"kordon/internal/nodriver"
	"kordon/internal/tcpboost"
	"kordon/internal/tgbridge"
	"kordon/internal/tray"
	"kordon/internal/updater"
	"kordon/internal/webui"
)

func main() {
	dataDir := resolveDataDir()

	uiAddr := flag.String("ui", "127.0.0.1:10809", "Web UI & REST API listen address")
	engineDirFlag := flag.String("engine", "", "Optional override path to winws2 engine directory (defaults to embedded bundle in %LocalAppData%\\Kordon\\engine)")
	profilePath := flag.String("profile", filepath.Join(dataDir, "kordon-profile.json"), "Path to synthesized per-service profile")
	dnsBackupPath := flag.String("dns-backup", filepath.Join(dataDir, "kordon-dns-backup.json"), "Path to crash-recovery DNS backup file")
	proxyBackupPath := flag.String("proxy-backup", filepath.Join(dataDir, "kordon-proxy-backup.json"), "Path to crash-recovery zero-driver proxy backup file")
	netThrottleBackupPath := filepath.Join(dataDir, "kordon-netthrottle-backup.json")
	runSynth := flag.Bool("synthesize", false, "Force full per-service auto-synthesis on startup")
	synthOnly := flag.Bool("synthesize-only", false, "Run per-service auto-synthesis, print report, save profile, and exit")
	diagBaseline := flag.Bool("diag-baseline", false, "Run clean ISP baseline diagnostics (without winws2) and exit")
	restoreDNSOnly := flag.Bool("restore-dns", false, "Restore Windows adapter DNS from crash-recovery backup and exit")
	enableDoHDNS := flag.Bool("dns", true, "Run local DoH DNS server (127.0.0.1:53 + [::1]:53) to defeat ISP DNS poisoning")
	trayMode := flag.Bool("tray", false, "Start minimized in the Windows system tray (alias for -minimized)")
	minimized := flag.Bool("minimized", false, "Start minimized in the Windows system tray without opening the desktop window")
	consoleMode := flag.Bool("console", false, "Run attached to terminal without tray icon or desktop window")
	openUI := flag.Bool("open-ui", false, "Open the Kordon window on startup (default in desktop mode)")
	relaunchWait := flag.Bool("relaunch", false, "Internal: wait briefly for previous instance to exit during self-update")
	uiWindowMode := flag.Bool("ui-window", false, "Internal: run isolated WebView2 desktop UI window")
	uiURLFlag := flag.String("ui-url", "", "Internal: loopback Web UI URL for -ui-window")
	uiDataFlag := flag.String("ui-data", "", "Internal: WebView2 data dir for -ui-window")
	uiTitleFlag := flag.String("ui-title", "Kordon", "Internal: window title for -ui-window")
	uiParentPIDFlag := flag.Int("ui-parent-pid", 0, "Internal: parent Kordon PID for -ui-window")
	flag.Parse()

	if *uiWindowMode {
		detachConsole()
		os.Exit(desktop.RunWindowProcess(*uiTitleFlag, *uiURLFlag, *uiDataFlag, *uiParentPIDFlag))
	}

	if *restoreDNSOnly {
		_ = nodriver.RestoreSavedProxy(*proxyBackupPath)
		if err := l3engine.RestoreSavedDNS(*dnsBackupPath); err != nil {
			log.Fatalf("[dns] не удалось восстановить DNS: %v", err)
		}
		return
	}

	desktopMode := runtime.GOOS == "windows" && !*consoleMode && !*synthOnly && !*diagBaseline
	startMinimized := *minimized || (*trayMode && !*openUI)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	resolver := dns.NewResolver()
	if *diagBaseline {
		l3engine.RunBaselineDiagnostics(ctx, resolver)
		return
	}

	activeUIAddr := *uiAddr
	openBrowser := func() {
		_ = openExternalURL("http://" + activeUIAddr)
	}

	if exe, err := os.Executable(); err == nil && exe != "" {
		updater.CleanupOldBinary(exe)
		go autostart.SyncPath(exe)
	}

	// Single-Instance Guard: never allow two competing Kordon / winws2 / WinDivert instances!
	var releaseInstanceOnce sync.Once
	var rawReleaseMutex func()
	releaseInstance := func() {
		releaseInstanceOnce.Do(func() {
			if rawReleaseMutex != nil {
				rawReleaseMutex()
			}
		})
	}
	if !*synthOnly {
		var acquired bool
		attempts := 1
		if *relaunchWait {
			attempts = 40 // up to 8s waiting for previous Kordon.exe to finish DNS restore & exit
		}
		for i := 0; i < attempts; i++ {
			rawReleaseMutex, acquired = acquireSingleInstance()
			if acquired {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if !acquired {
			if desktopMode {
				if !notifyExistingInstance() {
					openBrowser()
				}
			} else if *openUI {
				openBrowser()
			}
			return
		}
		defer releaseInstance()
		if *relaunchWait {
			if exe, err := os.Executable(); err == nil && exe != "" {
				updater.CleanupOldBinary(exe)
			}
		}
	}

	// Capture logs into an in-memory ring buffer so UI always shows live output even in GUI mode.
	logs := logbuf.New(250)
	if desktopMode {
		detachConsole()
		log.SetOutput(logs)
	} else {
		log.SetOutput(io.MultiWriter(os.Stderr, logs))
	}

	// Resolve or unpack the embedded engine payload into %LocalAppData%\Kordon\engine.
	resolvedEngineDir := strings.TrimSpace(*engineDirFlag)
	if resolvedEngineDir == "" {
		resolvedEngineDir = filepath.Join(dataDir, "engine")
		if err := engine.ExtractTo(resolvedEngineDir); err != nil {
			log.Printf("[engine] ошибка распаковки встроенного движка: %v", err)
			// Fallback to local ./engine directory if running from a source checkout
			localEng := defaultAppPath("engine")
			if info, serr := os.Stat(filepath.Join(localEng, "bin", "winws2.exe")); serr == nil && !info.IsDir() {
				resolvedEngineDir = localEng
			}
		}
	}

	mgr := l3engine.NewManager(resolvedEngineDir, *profilePath)
	ispStore := l3engine.NewISPProfileStore(filepath.Join(dataDir, "kordon-isp-profiles.json"))
	synth := l3engine.NewSynthesizer(mgr, resolver)
	synth.ISPStore = ispStore
	guard := anticheat.NewGuard()
	synth.IsGameRunning = guard.ActiveGame
	updateMonitor := updater.NewMonitor()

	winMgr := &desktop.Manager{
		Title:      "Kordon",
		URL:        "http://" + *uiAddr,
		DataPath:   filepath.Join(dataDir, "webview2"),
		OnFallback: openBrowser,
	}
	showWindow := func() {
		if desktopMode {
			winMgr.Show()
		} else {
			openBrowser()
		}
	}

	// Crash-recovery: if PC lost power during a zero-driver anti-cheat pause or active DoH DNS session,
	// immediately restore WinINET proxy and any persisted DNS backup before anything else runs!
	_ = nodriver.RestoreSavedProxy(*proxyBackupPath)
	if l3engine.RestoreSavedDNSIfPresent(*dnsBackupPath) {
		log.Printf("[dns] восстановлен сохранённый бэкап DNS после предыдущего аварийного завершения")
	}

	var dnsBackup *l3engine.DNSBackup
	var dnsMu sync.Mutex
	var dnsServerListening atomic.Bool
	var dnsPausedForVPN atomic.Bool
	var physIfIdx atomic.Uint32
	var physAliasMu sync.RWMutex
	physAlias := ""
	tcpBoost := tcpboost.New(resolver)
	setPhysNIC := func(idx uint32, alias string) {
		physIfIdx.Store(idx)
		physAliasMu.Lock()
		physAlias = alias
		physAliasMu.Unlock()
		resolver.SetBoundIfIndex(idx)
		tcpBoost.SetBoundIfIndex(idx)
	}
	getPhysAlias := func() string {
		physAliasMu.RLock()
		defer physAliasMu.RUnlock()
		return physAlias
	}
	initIfIdx, initAlias := netif.DetectPhysicalInterface()
	setPhysNIC(initIfIdx, initAlias)

	ambiPath := coexist.AmbiMarkerPath()
	kordonMarkerPath := coexist.KordonMarkerPath()
	ambiState, ambiOK := coexist.ReadAmbiState(ambiPath, nil)
	if !ambiOK {
		ambiState = nil
	}
	var ambiMu sync.RWMutex
	currentAmbi := ambiState
	var ambiServerIPs []string
	if ambiState != nil {
		ambiServerIPs = ambiState.ServerIPs
		if ambiState.Mode == "tun" {
			dnsPausedForVPN.Store(true)
		}
	}
	if err := mgr.SetCoexistence(l3engine.CoexistOptions{
		BoundIfIndex:      initIfIdx,
		ExcludedServerIPs: ambiServerIPs,
	}); err != nil {
		log.Printf("[coexist] предупреждение при инициализации исключений VPN: %v", err)
	}
	var cleanupOnce sync.Once

	noDriverProxy := nodriver.NewProxy()
	var proxyMu sync.Mutex
	var proxyBackup *nodriver.ProxyBackup

	tgBridge := tgbridge.New(resolver)
	// Ensure a persistent MTProto secret exists so the user's tg://proxy link stays stable across restarts
	if initP := mgr.Profile(); strings.TrimSpace(initP.TGBridgeSecret) == "" {
		initP.TGBridgeSecret = tgbridge.GenerateSecret()
		if initP.TGBridgePort <= 0 {
			initP.TGBridgePort = tgbridge.DefaultPort
		}
		_ = mgr.UpdateProfile(initP)
	}
	if initP := mgr.Profile(); !initP.TGBridgeDisabled {
		if _, berr := tgBridge.Start(tgbridge.Config{
			Enabled:      true,
			Port:         initP.TGBridgePort,
			Secret:       initP.TGBridgeSecret,
			CustomWorker: initP.TGBridgeWorker,
			LANEnabled:   initP.TGBridgeLAN,
		}); berr != nil {
			log.Printf("[tgbridge] предупреждение при старте Telegram-моста: %v", berr)
		}
	}

	enableNoDriverFallback := func() {
		if mgr.Profile().DisableNoDriverFallback {
			return
		}
		ambiMu.RLock()
		ambiCur := currentAmbi
		ambiMu.RUnlock()
		if ambiCur != nil && (ambiCur.Mode == "sysproxy" || ambiCur.Mode == "tun") {
			log.Printf("[nodriver] активен Ambi VPN (режим=%s) — системный WinINET-прокси не изменяется во избежание конфликта", ambiCur.Mode)
			return
		}
		proxyMu.Lock()
		defer proxyMu.Unlock()
		addr, err := noDriverProxy.Start(nodriver.DefaultListenAddr, mgr.Profile().ExcludeDomains)
		if err != nil {
			log.Printf("[nodriver] предупреждение: не удалось запустить бездрайверный прокси: %v", err)
			return
		}
		if proxyBackup == nil {
			if pb, perr := nodriver.EnableSystemProxy(addr, *proxyBackupPath); perr != nil {
				log.Printf("[nodriver] предупреждение: не удалось включить системный прокси Windows: %v", perr)
				noDriverProxy.Stop()
			} else {
				proxyBackup = pb
			}
		}
	}
	restoreNoDriverProxyRegistry := func() {
		proxyMu.Lock()
		defer proxyMu.Unlock()
		if proxyBackup != nil {
			proxyBackup.Restore()
			proxyBackup = nil
		} else {
			_ = nodriver.RestoreSavedProxy(*proxyBackupPath)
		}
	}
	disableNoDriverFallback := func() {
		restoreNoDriverProxyRegistry()
		noDriverProxy.Stop()
	}

	var dnsIPv6Listening atomic.Bool
	enableSystemDNS := func() {
		if !dnsServerListening.Load() || dnsPausedForVPN.Load() {
			return
		}
		dnsMu.Lock()
		defer dnsMu.Unlock()
		if dnsBackup != nil {
			return
		}
		if backup, berr := l3engine.EnableLocalDNSWithOptions(*dnsBackupPath, dnsIPv6Listening.Load()); berr != nil {
			log.Printf("[dns] предупреждение: не удалось переключить системный DNS (%v)", berr)
		} else {
			dnsBackup = backup
		}
	}
	restoreSystemDNS := func() {
		dnsMu.Lock()
		defer dnsMu.Unlock()
		if dnsBackup != nil {
			dnsBackup.Restore()
			dnsBackup = nil
		}
	}
	isLocalDNSOn := func() bool {
		dnsMu.Lock()
		defer dnsMu.Unlock()
		return dnsBackup != nil
	}

	var userStopped atomic.Bool
	synth.ShouldStop = func() bool { return userStopped.Load() }
	var publishKordonMarker func()
	pauseForAntiCheat := func(acName string) {
		mgr.PauseForAntiCheat(acName)
		l3engine.FlushWindowsDNS()
		enableNoDriverFallback()
		if publishKordonMarker != nil {
			publishKordonMarker()
		}
	}
	resumeFromAntiCheat := func() {
		disableNoDriverFallback()
		if userStopped.Load() {
			if publishKordonMarker != nil {
				publishKordonMarker()
			}
			return
		}
		_ = mgr.ResumeFromAntiCheat()
		if *enableDoHDNS && dnsServerListening.Load() && !dnsPausedForVPN.Load() && !isLocalDNSOn() {
			enableSystemDNS()
		}
		if publishKordonMarker != nil {
			publishKordonMarker()
		}
	}
	publishKordonMarker = func() {
		if kordonMarkerPath == "" {
			return
		}
		st := mgr.Status()
		coex := mgr.CoexistOptions()
		_ = coexist.WriteKordonState(kordonMarkerPath, coexist.KordonState{
			Version:                coexist.SchemaVersion,
			PID:                    uint32(os.Getpid()),
			UpdatedAtUnix:          time.Now().Unix(),
			IfIdxIsolated:          coex.BoundIfIndex > 0 && st.Running,
			BoundNICIfIndex:        coex.BoundIfIndex,
			DNSPaused:              !isLocalDNSOn(),
			ExcludeServerIPsActive: len(coex.ExcludedServerIPs) > 0,
		})
	}

	cleanup := func(fastShutdown bool) {
		cleanupOnce.Do(func() {
			if fastShutdown {
				log.Println("[kordon] завершение работы Windows: немедленное восстановление DNS и остановка движка...")
			} else {
				log.Println("[kordon] завершение работы: восстановление DNS, остановка winws2 и выгрузка WinDivert...")
			}
			// Always restore system DNS & WinINET proxy FIRST before any blocking wg.Wait(),
			// so an aggressive OS shutdown timeout can never leave 127.0.0.1 or a local proxy stuck!
			coexist.RemoveKordonState(kordonMarkerPath)
			synth.Cancel()
			restoreSystemDNS()
			restoreNoDriverProxyRegistry()
			stopWithCap := func(fn func(), cap time.Duration) {
				if !fastShutdown {
					fn()
					return
				}
				done := make(chan struct{})
				go func() {
					defer close(done)
					fn()
				}()
				select {
				case <-done:
				case <-time.After(cap):
				}
			}
			stopWithCap(noDriverProxy.Stop, 500*time.Millisecond)
			stopWithCap(tgBridge.Stop, 500*time.Millisecond)
			stopWithCap(tcpBoost.Stop, 500*time.Millisecond)
			if fastShutdown {
				winMgr.Close()
			} else {
				winMgr.CloseAndWait(2 * time.Second)
			}
			mgr.Stop()
			if !fastShutdown {
				l3engine.UnloadWinDivertDriver()
			}
		})
	}
	defer cleanup(false)

	// Guarantee DNS restore & WinDivert unload even on red X close, logoff, or Windows shutdown!
	if !desktopMode {
		tray.RegisterConsoleCloseHandler(func() {
			cleanup(true)
			stop()
		})
	}

	// Scan for conflicting bypass services (old zapret / GoodbyeDPI) and active VPNs
	acStatus := guard.ScanOnce()
	if len(acStatus.Conflicts) > 0 {
		log.Printf("[warn] обнаружены конфликтующие службы: %v — остановите их для стабильной работы", acStatus.Conflicts)
	}
	if ambiState != nil {
		dnsState := "активен"
		if dnsPausedForVPN.Load() {
			dnsState = "пауза под TUN"
		}
		log.Printf("[coexist] обнаружен Ambi VPN (режим=%s | исключено %d IP серверов | NIC %q idx=%d | DNS=%s)",
			ambiState.Mode, len(ambiState.ServerIPs), getPhysAlias(), physIfIdx.Load(), dnsState)
	} else if acStatus.ActiveVPN != "" {
		log.Printf("[warn] обнаружен активный VPN (%s) — возможен конфликт с WinDivert", acStatus.ActiveVPN)
	}

	if *synthOnly {
		fmt.Println("Kordon L3/L4 — Посервисный авто-синтез стратегий (YouTube, Discord+Фото, Игры/Fortnite, Весь зарубеж)")
		rep, err := synth.Synthesize(ctx)
		if err != nil {
			log.Fatalf("[synth] ошибка: %v", err)
		}
		printSynthesisReport(rep)
		return
	}

	var startupBusy atomic.Bool
	startupBusy.Store(true)

	// Start local DoH DNS server (127.0.0.1:53 + [::1]:53) and point Windows adapter DNS to it with disk crash-backup
	var dnsSrv *dns.LocalServer
	if *enableDoHDNS {
		initProf := mgr.Profile()
		dnsSrv = dns.NewLocalServer("127.0.0.1:53", resolver)
		dnsSrv.SetAIUnlock(initProf.AIUnlockEnabled)
		dnsSrv.SetTwitchUnlock(initProf.TwitchUnlockEnabled)
		dnsSrv.SetSpotifyUnlock(initProf.SpotifyUnlockEnabled())
		dnsSrv.SetAntiDropECH(!initProf.DisableAntiDropECH)
		dnsSrv.SetQUICDropDomains(l3engine.EffectiveQUICDropDomains(initProf))
		dnsSrv.SetBlockedYTClusters(initProf.BlockedYTClusters)
		synth.OnProfileApplied = func(p l3engine.Profile) {
			dnsSrv.SetAntiDropECH(!p.DisableAntiDropECH)
			dnsSrv.SetQUICDropDomains(l3engine.EffectiveQUICDropDomains(p))
		}
		dnsSrv.IsBusy = func() bool { return startupBusy.Load() || synth.IsSynthesizing() }
		dnsSrv.IsGameRunning = guard.ActiveGame
		dnsSrv.OnCacheFlushed = l3engine.FlushWindowsDNS
		dnsReady := make(chan dns.LocalServerReady, 1)
		go func() {
			_ = dnsSrv.ListenAndServeReady(ctx, dnsReady)
		}()
		select {
		case dr := <-dnsReady:
			if dr.Err != nil || !dr.IPv4OK {
				log.Printf("[dns] предупреждение: локальный DoH DNS на 127.0.0.1:53 не запустился (%v)", dr.Err)
			} else {
				dnsServerListening.Store(true)
				dnsIPv6Listening.Store(dr.IPv6OK)
				if boundAddr, tbErr := tcpBoost.Start(tcpboost.DefaultListenAddr, tcpboost.DefaultHosts); tbErr != nil {
					log.Printf("[tcpboost] предупреждение: не удалось запустить ускоритель загрузок Discord на %s (%v) — загрузки идут напрямую", tcpboost.DefaultListenAddr, tbErr)
				} else {
					log.Printf("[tcpboost] ускоритель загрузок Discord запущен на %s (TCP ECMP гонка %d портов для %s)", boundAddr, tcpboost.DefaultRaceCandidates, strings.Join(tcpboost.DefaultHosts, ", "))
					dnsSrv.TCPBoostReady = func() bool {
						st := mgr.Status()
						return st.Running && !st.PausedAntiCheat && !dnsPausedForVPN.Load()
					}
					dnsSrv.SetTCPBoost(tcpboost.DefaultBindIP, tcpboost.DefaultHosts)
				}
				enableSystemDNS()
				go dnsSrv.ProbeIPv6Health(ctx)
			}
		case <-time.After(3 * time.Second):
			log.Printf("[dns] предупреждение: истекло ожидание запуска локального DoH DNS на 127.0.0.1:53")
		}
	}

	startProtection := func() error {
		userStopped.Store(false)
		disableNoDriverFallback()
		enableSystemDNS()
		if err := mgr.ForceStart(); err != nil {
			restoreSystemDNS()
			publishKordonMarker()
			return err
		}
		l3engine.FlushWindowsDNS()
		publishKordonMarker()
		return nil
	}
	startProtectionAuto := func() error {
		if userStopped.Load() {
			return nil
		}
		if mgr.Status().PausedAntiCheat {
			return l3engine.ErrPausedAntiCheat
		}
		disableNoDriverFallback()
		enableSystemDNS()
		if err := mgr.Start(); err != nil {
			restoreSystemDNS()
			publishKordonMarker()
			return err
		}
		l3engine.FlushWindowsDNS()
		publishKordonMarker()
		return nil
	}
	stopProtection := func() {
		userStopped.Store(true)
		synth.Cancel()
		disableNoDriverFallback()
		mgr.Stop()
		restoreSystemDNS()
		publishKordonMarker()
	}
	handleStopConflicts := func() ([]string, error) {
		wasRunning := mgr.Status().Running
		if wasRunning {
			// Stop winws2 + GameFilter BEFORE UnloadWinDivertDriver() so WinDivert never enters SERVICE_DELETE_PENDING (1072).
			mgr.Stop()
		}
		stopped, err := guard.StopConflictingServices()
		l3engine.UnloadWinDivertDriver()
		if err == nil && !userStopped.Load() && !mgr.Status().PausedAntiCheat {
			_ = startProtectionAuto()
		}
		return stopped, err
	}
	handleStopVPNs := func() ([]string, error) {
		stopped, err := guard.StopConflictingVPNs()
		l3engine.FlushWindowsDNS()
		if err == nil && !userStopped.Load() && !mgr.Status().Running && !mgr.Status().PausedAntiCheat {
			_ = startProtectionAuto()
		}
		return stopped, err
	}
	handleRestoreDNS := func() error {
		disableNoDriverFallback()
		restoreSystemDNS()
		return l3engine.RestoreSavedDNS(*dnsBackupPath)
	}
	handleFullUninstall := func() error {
		log.Println("[kordon] полное удаление следов: восстановление DNS, автозапуска и очистка данных...")
		userStopped.Store(true)
		cleanup(false)
		_ = autostart.Disable()
		_ = l3engine.RestoreSavedDNS(*dnsBackupPath)
		_ = l3engine.RestoreNetThrottleIfManaged(netThrottleBackupPath)
		if dataDir != "" {
			_ = os.RemoveAll(dataDir)
		}
		stop()
		tray.Quit()
		return nil
	}
	handleSystemResume := func() {
		if userStopped.Load() {
			return
		}
		log.Println("[power] выход из сна — проверка DNS, маршрутов и ядра Kordon...")
		select {
		case <-ctx.Done():
			return
		case <-time.After(1500 * time.Millisecond):
		}
		var idx uint32
		var alias string
		deadline := time.Now().Add(8500 * time.Millisecond)
		for {
			idx, alias = netif.DetectPhysicalInterface()
			if idx > 0 || time.Now().After(deadline) {
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(500 * time.Millisecond):
			}
		}
		if idx > 0 {
			setPhysNIC(idx, alias)
			curCoex := mgr.CoexistOptions()
			curCoex.BoundIfIndex = idx
			_ = mgr.SetCoexistence(curCoex)
		}
		resolver.CloseIdleConnections()
		if *enableDoHDNS && dnsServerListening.Load() && !dnsPausedForVPN.Load() {
			restoreSystemDNS()
			enableSystemDNS()
			if !isLocalDNSOn() {
				select {
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
				}
				enableSystemDNS()
			}
		}
		l3engine.FlushWindowsDNS()
		st := mgr.Status()
		if !st.PausedAntiCheat && !st.Running {
			_ = mgr.Start()
		}
		publishKordonMarker()
		go resolver.ProbeAndRankUpstreams(ctx)
		if dnsSrv != nil {
			go dnsSrv.ProbeIPv6Health(ctx)
			if mgr.Profile().AIUnlockEnabled {
				go dnsSrv.RefreshAIUpstreamPeriodic(ctx)
			}
			if mgr.Profile().TwitchUnlockEnabled {
				go dnsSrv.RefreshTwitchUpstreamPeriodic(ctx)
			}
			if mgr.Profile().SpotifyUnlockEnabled() {
				go dnsSrv.RefreshSpotifyUpstreamPeriodic(ctx)
			}
		}
	}

	requestShutdown := func() {
		userStopped.Store(true)
		cleanup(false)
		stop()
		tray.Quit()
	}
	requestUpdateRestart := func(exePath string) {
		log.Println("[updater] завершение текущей версии и запуск обновлённого Kordon...")
		userStopped.Store(true)
		cleanup(false)
		releaseInstance()
		if err := updater.RelaunchSelf(exePath); err != nil {
			log.Printf("[updater] не удалось запустить обновлённый Kordon автоматически: %v", err)
		}
		stop()
		tray.Quit()
	}
	systemShutdown := func() {
		userStopped.Store(true)
		cleanup(true)
		stop()
	}

	uiSrv := &webui.Server{
		ListenAddr:       *uiAddr,
		DataDir:          dataDir,
		LocalDNSOn:       isLocalDNSOn(),
		LocalDNSFunc:     isLocalDNSOn,
		AIStatusFunc:       dnsSrv.ActiveAIStatus,
		TwitchStatusFunc:   dnsSrv.ActiveTwitchStatus,
		SpotifyStatusFunc:  dnsSrv.ActiveSpotifyStatus,
		IPv6GuardFunc:      dnsSrv.IPv6GuardActive,
		NoDriverStatusFunc: noDriverProxy.Status,
		TCPBoostStatusFunc: tcpBoost.Status,
		CoexistStatusFunc: func() webui.CoexistStatus {
			ambiMu.RLock()
			cur := currentAmbi
			ambiMu.RUnlock()
			if cur == nil {
				return webui.CoexistStatus{}
			}
			coex := mgr.CoexistOptions()
			st := mgr.Status()
			return webui.CoexistStatus{
				Active:        true,
				App:           "Ambi VPN",
				Mode:          cur.Mode,
				ProxyPort:     cur.ProxyPort,
				ExcludedIPs:   len(coex.ExcludedServerIPs),
				BoundNIC:      getPhysAlias(),
				BoundIfIndex:  coex.BoundIfIndex,
				IfIdxIsolated: coex.BoundIfIndex > 0 && st.Running,
				DNSPaused:     !isLocalDNSOn(),
			}
		},
		CheckAIFunc:        dnsSrv.CheckAIServices,
		RefreshAIFunc:      dnsSrv.RotateAIUpstream,
		Resolver:           resolver,
		ISPStore:           ispStore,
		Manager:            mgr,
		Synthesizer:        synth,
		Guard:              guard,
		TGBridge:           tgBridge,
		UpdateMonitor:      updateMonitor,
		Logs:               logs,
		OnStart:            startProtection,
		OnStop:             stopProtection,
		OnAntiCheatSafe:    func() { pauseForAntiCheat("Ручной безопасный режим") },
		OnOpenURL:          openExternalURL,
		OnStopConflicts:    handleStopConflicts,
		OnStopVPNs:         handleStopVPNs,
		OnRestoreDNS:       handleRestoreDNS,
		OnFullUninstall:    handleFullUninstall,
		OnUpdateRestart:    requestUpdateRestart,
		NetThrottleStatusFunc: func() l3engine.NetThrottleStatus {
			return l3engine.GetNetThrottleStatus(netThrottleBackupPath)
		},
		OnSetNetThrottle: func(enabled bool) (l3engine.NetThrottleStatus, error) {
			return l3engine.SetNetThrottleDisabled(netThrottleBackupPath, enabled)
		},
		OnProfileSaved: func(p l3engine.Profile) {
			if dnsSrv != nil {
				dnsSrv.SetAIUnlock(p.AIUnlockEnabled)
				dnsSrv.SetTwitchUnlock(p.TwitchUnlockEnabled)
				dnsSrv.SetSpotifyUnlock(p.SpotifyUnlockEnabled())
				dnsSrv.SetAntiDropECH(!p.DisableAntiDropECH)
				dnsSrv.SetQUICDropDomains(l3engine.EffectiveQUICDropDomains(p))
				dnsSrv.SetBlockedYTClusters(p.BlockedYTClusters)
				if p.AIUnlockEnabled {
					go dnsSrv.RefreshAIUpstream(ctx)
				}
				if p.TwitchUnlockEnabled {
					go dnsSrv.RefreshTwitchUpstream(ctx)
				}
				if p.SpotifyUnlockEnabled() {
					go dnsSrv.RefreshSpotifyUpstream(ctx)
				}
			}
			if sig := l3engine.DetectNetworkSignature(); sig.Key != "" {
				_ = ispStore.Save(sig, p)
			}
		},
		OnShutdown: requestShutdown,
	}

	uiLn, boundAddr, uiBindErr := webui.ListenWithFallback(*uiAddr)
	if uiBindErr != nil {
		log.Printf("[webui] ошибка привязки локального порта: %v", uiBindErr)
	} else {
		activeUIAddr = boundAddr
		uiSrv.ListenAddr = boundAddr
		winMgr.URL = "http://" + boundAddr
		if boundAddr != *uiAddr {
			log.Printf("[webui] порт %s занят другой программой (например v2rayN/VPN) — панель Kordon перенесена на http://%s", *uiAddr, boundAddr)
		} else {
			log.Printf("[webui] панель управления Kordon: http://%s", boundAddr)
		}
		go func() {
			if err := uiSrv.Serve(ctx, uiLn); err != nil {
				log.Printf("[webui] error: %v", err)
			}
		}()
	}

	if (desktopMode && !startMinimized) || (!desktopMode && *openUI) {
		go func() {
			time.Sleep(80 * time.Millisecond)
			showWindow()
		}()
	}

	// Start Anti-Cheat Guard background watcher (native Win32 Toolhelp32, zero process spawns)
	prof := mgr.Profile()
	initPausedAC := prof.AntiCheatAuto && acStatus.DetectedAntiCheat != ""
	go guard.WatchWithState(
		ctx,
		func() bool { return mgr.Profile().AntiCheatAuto },
		initPausedAC,
		func() bool { return mgr.Status().PausedAntiCheat },
		pauseForAntiCheat,
		resumeFromAntiCheat,
	)

	// Start Health Watchdog (lightweight, pauses automatically while any game is running)
	go synth.RunWatchdog(ctx, 4*time.Minute)

	// Start automatic GitHub Releases update check shortly after DNS/engine warmup + every 6 hours
	go updateMonitor.RunAutoCheck(ctx, 2500*time.Millisecond, 12*time.Second, 6*time.Hour, log.Printf)

	// Startup flow: start saved profile immediately (~0.5s), then apply Smart Startup:
	// - If a strict anti-cheat is already running at startup -> pause immediately without loading WinDivert.
	// - Explicit -synthesize or first-ever launch -> run full synthesis.
	// - Otherwise run a fast 2s health check; trigger full 60s re-synthesis ONLY if something actually failed!
	var startErr error
	if initPausedAC {
		pauseForAntiCheat(acStatus.DetectedAntiCheat)
		startErr = fmt.Errorf("пауза античита: %s", acStatus.DetectedAntiCheat)
	} else {
		startErr = mgr.Start()
		if startErr != nil {
			log.Printf("[l3engine] предупреждение при старте: %v", startErr)
		}
	}
	publishKordonMarker()
	go resolver.ProbeAndRankUpstreams(ctx)
	go coexist.WatchAmbi(ctx, ambiPath, ambiState, func(st *coexist.AmbiState) {
		ambiMu.Lock()
		currentAmbi = st
		ambiMu.Unlock()
		idx, alias := netif.DetectPhysicalInterface()
		if idx > 0 {
			setPhysNIC(idx, alias)
		} else {
			idx = physIfIdx.Load()
		}
		var ips []string
		wantDNSPause := false
		modeStr := "stopped"
		if st != nil {
			ips = st.ServerIPs
			modeStr = st.Mode
			wantDNSPause = st.Mode == "tun"
		}
		prevPause := dnsPausedForVPN.Swap(wantDNSPause)
		if wantDNSPause && !prevPause {
			restoreSystemDNS()
			log.Printf("[coexist] Ambi перешёл в TUN — системный DNS возвращён ОС, WinDivert изолирован на NIC %q (idx=%d)", getPhysAlias(), idx)
		} else if !wantDNSPause && prevPause && !userStopped.Load() && !mgr.Status().PausedAntiCheat {
			enableSystemDNS()
		}
		if err := mgr.SetCoexistence(l3engine.CoexistOptions{
			BoundIfIndex:      idx,
			ExcludedServerIPs: ips,
		}); err != nil {
			log.Printf("[coexist] ошибка обновления исключений Ambi: %v", err)
		}
		if st != nil {
			log.Printf("[coexist] обновлён профиль совместимости с Ambi (режим=%s | исключено %d IP | NIC %q idx=%d)",
				modeStr, len(ips), getPhysAlias(), idx)
		} else {
			log.Printf("[coexist] Ambi остановлен — исключения VPN-серверов очищены")
		}
		publishKordonMarker()
	})
	// Launch initial AI & Twitch Smart-DoH discovery IMMEDIATELY in parallel (~1-2s)
	// so Gemini never sits on an unverified /sorry/-flagged default while Smart Startup or parallel synthesis runs!
	if dnsSrv != nil {
		if prof.AIUnlockEnabled {
			go dnsSrv.RefreshAIUpstream(ctx)
		}
		if prof.TwitchUnlockEnabled {
			go dnsSrv.RefreshTwitchUpstream(ctx)
		}
		if prof.SpotifyUnlockEnabled() {
			go dnsSrv.RefreshSpotifyUpstream(ctx)
		}
		go dnsSrv.RefreshTelegramWebFallback(ctx)
	}
	if startErr == nil {
		if *runSynth || prof.LastSynthesized.IsZero() {
			log.Printf("[kordon] первичный авто-синтез стратегий под вашего провайдера (~35 сек)...")
			go func() {
				defer startupBusy.Store(false)
				rep, err := synth.Synthesize(ctx)
				if err != nil {
					log.Printf("[synth] ошибка синтеза (%v) — остаёмся на текущем профиле", err)
					return
				}
				if !desktopMode {
					printSynthesisReport(rep)
				}
				startupBusy.Store(false)
				if dnsSrv != nil {
					p := mgr.Profile()
					dnsSrv.SetAntiDropECH(!p.DisableAntiDropECH)
					dnsSrv.SetQUICDropDomains(l3engine.EffectiveQUICDropDomains(p))
					if p.AIUnlockEnabled {
						st := dnsSrv.ActiveAIStatus()
						if !st.Checked || st.ProxyIP == "" {
							go dnsSrv.RefreshAIUpstream(ctx)
						}
					}
					if p.TwitchUnlockEnabled {
						tst := dnsSrv.ActiveTwitchStatus()
						if !tst.Checked || tst.ProxyIP == "" {
							go dnsSrv.RefreshTwitchUpstream(ctx)
						}
					}
					if p.SpotifyUnlockEnabled() {
						sst := dnsSrv.ActiveSpotifyStatus()
						if !sst.Checked || sst.ProxyIP == "" {
							go dnsSrv.RefreshSpotifyUpstream(ctx)
						}
					}
				}
			}()
		} else {
			go func() {
				defer startupBusy.Store(false)
				// Brief settle window so newly spawned winws2.exe finishes Cygwin/Lua/WinDivert init before probing
				time.Sleep(350 * time.Millisecond)
				res := synth.CheckHealth(ctx)
				okCnt, coreDown, criticalDown, failedHosts := evaluateStartupHealth(res)
				if len(failedHosts) > 0 {
					log.Printf("[health] умный старт: %d/%d сервисов доступны (базовых сбоев YT/DC: %d | критических: %d | fail: %s)",
						okCnt, len(res), coreDown, criticalDown, strings.Join(failedHosts, ", "))
				} else {
					log.Printf("[health] умный старт: %d/%d сервисов доступны (0 сбоев)", okCnt, len(res))
				}

				syncDNSAfterSynth := func() {
					if dnsSrv == nil {
						return
					}
					p := mgr.Profile()
					dnsSrv.SetAntiDropECH(!p.DisableAntiDropECH)
					dnsSrv.SetQUICDropDomains(l3engine.EffectiveQUICDropDomains(p))
					if p.AIUnlockEnabled {
						st := dnsSrv.ActiveAIStatus()
						if !st.Checked || st.ProxyIP == "" {
							go dnsSrv.RefreshAIUpstream(ctx)
						}
					}
					if p.TwitchUnlockEnabled {
						tst := dnsSrv.ActiveTwitchStatus()
						if !tst.Checked || tst.ProxyIP == "" {
							go dnsSrv.RefreshTwitchUpstream(ctx)
						}
					}
					if p.SpotifyUnlockEnabled() {
						sst := dnsSrv.ActiveSpotifyStatus()
						if !sst.Checked || sst.ProxyIP == "" {
							go dnsSrv.RefreshSpotifyUpstream(ctx)
						}
					}
				}

				needUpgrade := prof.SynthVersion < l3engine.CurrentSynthVersion
				degraded := coreDown >= 1 || criticalDown >= 2 || okCnt <= len(res)-3
				activeGame := guard.ActiveGame()
				switch {
				case !(needUpgrade || degraded):
					log.Printf("[kordon] сохранённый профиль полностью здоров — пересинтез не требуется (0 сек простоя)")
				case !prof.SynthOnStartup:
					log.Printf("[kordon] требуется обновление/пересинтез профиля (v%d→v%d, %d/%d доступно), но авто-синтез при старте отключён в настройках",
						prof.SynthVersion, l3engine.CurrentSynthVersion, okCnt, len(res))
				case activeGame != "":
					log.Printf("[kordon] требуется обновление/пересинтез профиля (v%d→v%d, %d/%d доступно), но запущена игра (%s) — отложено до выхода из игры",
						prof.SynthVersion, l3engine.CurrentSynthVersion, okCnt, len(res), activeGame)
					origDegraded := degraded
					go func() {
						ticker := time.NewTicker(5 * time.Second)
						defer ticker.Stop()
						idleChecks := 0
						for {
							select {
							case <-ctx.Done():
								return
							case <-ticker.C:
								if userStopped.Load() {
									return
								}
								if guard.ActiveGame() != "" {
									idleChecks = 0
									continue
								}
								st := mgr.Status()
								if st.PausedAntiCheat || !st.Running || synth.IsSynthesizing() {
									idleChecks = 0
									continue
								}
								idleChecks++
								if idleChecks < 2 {
									continue
								}
								curProf := mgr.Profile()
								if !curProf.SynthOnStartup {
									return
								}
								runNow := curProf.SynthVersion < l3engine.CurrentSynthVersion
								if !runNow && origDegraded {
									hRes := synth.CheckHealth(ctx)
									hOK, hCore, hCrit, _ := evaluateStartupHealth(hRes)
									runNow = hCore >= 1 || hCrit >= 2 || hOK <= len(hRes)-3
								}
								if !runNow {
									return
								}
								log.Printf("[kordon] игра закрыта — запуск отложенного обновления/пересинтеза профиля (v%d→v%d)...",
									curProf.SynthVersion, l3engine.CurrentSynthVersion)
								rep, err := synth.Synthesize(ctx)
								if err != nil {
									log.Printf("[synth] ошибка отложенного синтеза (%v) — остаёмся на текущем профиле", err)
									return
								}
								if !desktopMode {
									printSynthesisReport(rep)
								}
								syncDNSAfterSynth()
								return
							}
						}
					}()
				default:
					if needUpgrade {
						log.Printf("[kordon] сохранённый профиль от старой версии (%d < %d) — запуск автоматического обновления...", prof.SynthVersion, l3engine.CurrentSynthVersion)
					} else {
						log.Printf("[kordon] обнаружена деградация сохранённого профиля — запуск авто-синтеза...")
					}
					rep, err := synth.Synthesize(ctx)
					if err != nil {
						log.Printf("[synth] ошибка синтеза (%v) — остаёмся на текущем профиле", err)
						return
					}
					if !desktopMode {
						printSynthesisReport(rep)
					}
				}
				startupBusy.Store(false)
				syncDNSAfterSynth()
			}()
		}
	} else {
		startupBusy.Store(false)
	}

	// Start periodic AI Smart-DoH refresh loop (automatically skips while Synthesizer is busy)
	if dnsSrv != nil {
		go dnsSrv.RunAIRefreshLoop(ctx)
	}

	// Start zero-spawn Network/ISP Change Detector (Ethernet <-> Wi-Fi <-> Mobile Hotspot)
	go l3engine.WatchNetworkChanges(ctx, guard.ActiveGame, func(prev, cur l3engine.NetworkSignature) {
		if userStopped.Load() || mgr.Status().PausedAntiCheat {
			return
		}
		if idx, alias := netif.DetectPhysicalInterface(); idx > 0 {
			setPhysNIC(idx, alias)
			curCoex := mgr.CoexistOptions()
			curCoex.BoundIfIndex = idx
			_ = mgr.SetCoexistence(curCoex)
		}
		resolver.CloseIdleConnections()
		// Rebind or activate local DoH DNS on the newly active physical network adapter
		// (handles both Ethernet <-> Wi-Fi switches and Wi-Fi coming online after an offline boot).
		if *enableDoHDNS && dnsServerListening.Load() && !dnsPausedForVPN.Load() {
			if isLocalDNSOn() {
				restoreSystemDNS()
			}
			enableSystemDNS()
		}
		publishKordonMarker()
		go resolver.ProbeAndRankUpstreams(ctx)

		if ent, ok := ispStore.Lookup(cur.Key); ok {
			p := mgr.Profile()
			p.YouTubeStrategy = ent.YouTubeStrategy
			p.DiscordStrategy = ent.DiscordStrategy
			if ent.CloudflareStrategy != "" {
				p.CloudflareStrategy = ent.CloudflareStrategy
			}
			p.GamesStrategy = ent.GamesStrategy
			p.GeneralStrategy = ent.GeneralStrategy
			if len(ent.FallbackStrategies) > 0 {
				p.FallbackStrategies = ent.FallbackStrategies
			}
			log.Printf("[netwatch] найден сохранённый профиль для сети %s — мгновенное переключение (YT=%s | DC=%s | CF=%s | GM=%s | GEN=%s)",
				cur.Key, p.YouTubeStrategy, p.DiscordStrategy, p.CloudflareStrategy, p.GamesStrategy, p.GeneralStrategy)
			_ = mgr.UpdateProfile(p)
		} else if prev.Key != "" || !startupBusy.Load() {
			log.Printf("[netwatch] новая сеть/провайдер (%s) — запуск авто-синтеза стратегий...", cur.Key)
			_, _ = synth.Synthesize(ctx)
		}

		if dnsSrv != nil {
			curProf := mgr.Profile()
			dnsSrv.SetAntiDropECH(!curProf.DisableAntiDropECH)
			dnsSrv.SetQUICDropDomains(l3engine.EffectiveQUICDropDomains(curProf))
			if curProf.AIUnlockEnabled {
				go dnsSrv.RefreshAIUpstream(ctx)
			}
			if curProf.TwitchUnlockEnabled {
				go dnsSrv.RefreshTwitchUpstream(ctx)
			}
			if curProf.SpotifyUnlockEnabled() {
				go dnsSrv.RefreshSpotifyUpstream(ctx)
			}
			go dnsSrv.RefreshTelegramWebFallback(ctx)
		}
	})

	if desktopMode {
		log.Printf("[kordon] запущен в системном трее (API: http://%s)", activeUIAddr)
		go func() {
			<-ctx.Done()
			tray.Quit()
		}()
		_ = tray.Run("Kordon — Защита и обход блокировок", tray.Callbacks{
			OnOpenUI:         showWindow,
			OnStart:          func() { _ = startProtection() },
			OnStop:           stopProtection,
			OnSynth:          func() { _, _ = synth.Synthesize(ctx) },
			OnAntiCheat:      func() { pauseForAntiCheat("Ручной безопасный режим") },
			OnExit:           requestShutdown,
			OnSystemShutdown: systemShutdown,
			OnSystemResume:   handleSystemResume,
		})
		cleanup(false)
		return
	}

	log.Printf("[kordon] ядро запущено. Для выхода и чистой выгрузки WinDivert нажмите Ctrl+C.")
	<-ctx.Done()
}

func shortHealthErr(err string) string {
	s := strings.TrimSpace(err)
	if s == "" {
		return ""
	}
	low := strings.ToLower(s)
	switch {
	case strings.Contains(low, "timeout") || strings.Contains(low, "deadline exceeded"):
		return "timeout"
	case strings.Contains(low, "stall"):
		return "stall"
	case strings.Contains(low, "reset") || strings.Contains(low, "eof"):
		return "reset"
	case strings.HasPrefix(low, "dns:"):
		return "dns"
	}
	if len(s) > 28 {
		return s[:28]
	}
	return s
}

func evaluateStartupHealth(res []l3engine.HealthResult) (okCnt int, coreDown int, criticalDown int, failedHosts []string) {
	for _, r := range res {
		if r.OK {
			okCnt++
			continue
		}
		if reason := shortHealthErr(r.Error); reason != "" {
			failedHosts = append(failedHosts, fmt.Sprintf("%s(%s)", r.Host, reason))
		} else {
			failedHosts = append(failedHosts, r.Host)
		}
		switch r.Host {
		case "www.youtube.com", "discord.com", "cdn.discordapp.com", "media.discordapp.net", "x.com", "cdnjs.cloudflare.com":
			coreDown++
			criticalDown++
		case "www.instagram.com", "www.roblox.com", "sc0ak.rbxcdn.com", "store.epicgames.com":
			criticalDown++
		}
	}
	return okCnt, coreDown, criticalDown, failedHosts
}

func defaultAppPath(name string) string {
	exe, err := os.Executable()
	if err == nil {
		return filepath.Join(filepath.Dir(exe), name)
	}
	return name
}

func printSynthesisReport(rep *l3engine.SynthesisReport) {
	fmt.Printf("\n=== [БЛОК 2] МАТРИЦА ВСЕХ СЕМЕЙСТВ СТРАТЕГИЙ (по классам) ===\n")
	fmt.Printf("%-22s %-14s %-14s %-14s %-14s %-14s\n", "СТРАТЕГИЯ", "YOUTUBE", "DISCORD+ФОТО", "CLOUDFLARE", "GAMES", "GENERAL/16K")
	fmt.Println("----------------------------------------------------------------------------------------------------")
	for idx, spec := range l3engine.Catalog {
		fmtCell := func(cls l3engine.ServiceClass) string {
			scores := rep.Matrix[cls]
			if idx >= len(scores) {
				return "-"
			}
			sc := scores[idx]
			if sc.Passed == 0 {
				return fmt.Sprintf("0/%d", sc.Total)
			}
			return fmt.Sprintf("%d/%d (%dms)", sc.Passed, sc.Total, sc.AvgLatencyMs)
		}
		fmt.Printf("%-22s %-14s %-14s %-14s %-14s %-14s\n",
			spec.ID,
			fmtCell(l3engine.ClassYouTube),
			fmtCell(l3engine.ClassDiscord),
			fmtCell(l3engine.ClassCloudflare),
			fmtCell(l3engine.ClassGames),
			fmtCell(l3engine.ClassGeneral),
		)
	}

	fmt.Printf("\n=== [БЛОК 3] СИНТЕЗИРОВАННЫЙ СУПЕР-ПРОФИЛЬ (%d ms) ===\n", rep.DurationMs)
	fmt.Printf("  YouTube / GoogleVideo : %s (WS=%s)\n", rep.BestProfile.YouTubeStrategy, rep.BestProfile.YouTubeWSMode)
	fmt.Printf("  Discord (Чаты + Фото) : %s (Voice=%s)\n", rep.BestProfile.DiscordStrategy, rep.BestProfile.DiscordVoiceMode)
	fmt.Printf("  Cloudflare (16-20KB)  : %s\n", rep.BestProfile.CloudflareStrategy)
	fmt.Printf("  Games (Fortnite/Epic) : %s (GameFilter=%s)\n", rep.BestProfile.GamesStrategy, rep.BestProfile.GameFilterMode)
	fmt.Printf("  General / 16-20KB     : %s\n\n", rep.BestProfile.GeneralStrategy)

	fmt.Printf("%-10s %-24s %-46s %-6s %-8s %s\n", "КЛАСС", "СЕРВИС", "ХОСТ", "СТАТУС", "ПИНГ", "ОШИБКА")
	fmt.Println("----------------------------------------------------------------------------------------------------------------")
	for _, h := range rep.FinalHealth {
		st := "FAIL"
		lat := "-"
		if h.OK {
			st = "OK"
			lat = fmt.Sprintf("%d ms", h.LatencyMs)
		}
		fmt.Printf("%-10s %-24s %-46s %-6s %-8s %s\n", h.Class, h.Name, h.Host, st, lat, h.Error)
	}
	fmt.Printf("\nИтого после синтеза: %d/%d сервисов работают.\n", rep.PassedTargets, rep.TotalTargets)
}
