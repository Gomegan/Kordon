//go:build !windows

package tray

type Callbacks struct {
	OnOpenUI          func()
	OnStart           func()
	OnStop            func()
	OnSynth           func()
	OnAntiCheat       func()
	OnExit            func()
	OnQueryEndSession func()
	OnSystemShutdown  func()
	OnSystemResume    func()
}

func RegisterConsoleCloseHandler(onClose func()) {}
func Quit()                                      {}
func Run(tooltip string, cb Callbacks) error     { return nil }
