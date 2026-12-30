package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"

	"kordon/internal/winsys"
)

const (
	crashLogFileName   = "kordon-crash.log"
	uiCrashLogFileName = "kordon-ui-crash.log"
	sessionLogFileName = "kordon.log"
	maxLogFileBytes    = 2 << 20 // 2 MiB active + 2 MiB .1 backup
)

var (
	logTokenRedactRe    = regexp.MustCompile(`(?i)kordon_token=[0-9a-f]+`)
	logTGSecretRedactRe = regexp.MustCompile(`(?i)(secret=)[0-9a-f]{16,}`)
)

func redactSensitiveLog(p []byte) []byte {
	s := string(p)
	sl := strings.ToLower(s)
	if !strings.Contains(sl, "kordon_token=") && !strings.Contains(sl, "secret=") {
		return p
	}
	s = logTokenRedactRe.ReplaceAllString(s, "kordon_token=%REDACTED%")
	s = logTGSecretRedactRe.ReplaceAllString(s, "${1}%REDACTED%")
	return []byte(s)
}

func ensureSafeLogDir(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return fmt.Errorf("empty log directory")
	}
	if err := winsys.CheckNoReparseComponents(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return winsys.CheckNoReparseComponents(dir)
}

func checkRegularOrMissing(path string) (int64, error) {
	isRP, err := winsys.IsReparsePoint(path)
	if err != nil {
		return 0, err
	}
	if isRP {
		return 0, fmt.Errorf("refusing reparse point %s", path)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	if !fi.Mode().IsRegular() {
		return 0, fmt.Errorf("refusing non-regular file %s", path)
	}
	return fi.Size(), nil
}

func rotateLogFile(path string) error {
	bak := path + ".1"
	if _, err := checkRegularOrMissing(bak); err != nil {
		return err
	}
	_ = os.Remove(bak)
	return os.Rename(path, bak)
}

func openAppendRegular(path string) (*os.File, error) {
	if _, err := checkRegularOrMissing(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		if err == nil {
			err = fmt.Errorf("opened non-regular file %s", path)
		}
		return nil, err
	}
	return f, nil
}

// setupCrashOutput binds Go's runtime crash handler (unhandled panics, fatal runtime errors,
// and Windows VEH faults such as 0xc0000005) to a durable append-only file on disk.
// Existing dumps smaller than maxBytes are preserved intact across restarts until inspected.
func setupCrashOutput(dataDir, fileName string, maxBytes int64) (string, int64, error) {
	if maxBytes <= 0 {
		maxBytes = maxLogFileBytes
	}
	if err := ensureSafeLogDir(dataDir); err != nil {
		return "", 0, err
	}
	path := filepath.Join(dataDir, fileName)
	prevSize, err := checkRegularOrMissing(path)
	if err != nil {
		return "", 0, err
	}
	if prevSize >= maxBytes {
		if rerr := rotateLogFile(path); rerr != nil {
			return "", prevSize, rerr
		}
	}
	f, err := openAppendRegular(path)
	if err != nil {
		return "", prevSize, err
	}
	defer f.Close() // SetCrashOutput duplicates the file descriptor.
	if err := debug.SetCrashOutput(f, debug.CrashOptions{}); err != nil {
		return "", prevSize, err
	}
	return path, prevSize, nil
}

// existingFileSize returns the size of a safe regular file inside dataDir (0 if missing or unsafe).
func existingFileSize(dataDir, fileName string) (string, int64) {
	if strings.TrimSpace(dataDir) == "" {
		return "", 0
	}
	if err := winsys.CheckNoReparseComponents(dataDir); err != nil {
		return "", 0
	}
	path := filepath.Join(dataDir, fileName)
	sz, err := checkRegularOrMissing(path)
	if err != nil || sz <= 0 {
		return "", 0
	}
	return path, sz
}

// rotatingLogWriter writes log records directly to disk (no user-space buffering) so the final
// events remain intact even if the process is terminated abruptly.
type rotatingLogWriter struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	curSize  int64
	file     *os.File
	closed   bool
}

func openRotatingLogWriter(dataDir, fileName string, maxBytes int64) (*rotatingLogWriter, error) {
	if maxBytes <= 0 {
		maxBytes = maxLogFileBytes
	}
	if err := ensureSafeLogDir(dataDir); err != nil {
		return nil, err
	}
	path := filepath.Join(dataDir, fileName)
	curSize, err := checkRegularOrMissing(path)
	if err != nil {
		return nil, err
	}
	if curSize >= maxBytes {
		if rerr := rotateLogFile(path); rerr != nil {
			return nil, rerr
		}
		curSize = 0
	}
	f, err := openAppendRegular(path)
	if err != nil {
		return nil, err
	}
	return &rotatingLogWriter{
		path:     path,
		maxBytes: maxBytes,
		curSize:  curSize,
		file:     f,
	}, nil
}

func (w *rotatingLogWriter) Write(p []byte) (int, error) {
	if w == nil || len(p) == 0 {
		return len(p), nil
	}
	clean := redactSensitiveLog(p)

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.file == nil {
		return len(p), nil
	}
	if w.curSize > 0 && w.curSize+int64(len(clean)) > w.maxBytes {
		_ = w.file.Close()
		w.file = nil
		if err := rotateLogFile(w.path); err != nil {
			// Best-effort reopen so subsequent logs are not permanently dropped.
			if f, oerr := openAppendRegular(w.path); oerr == nil {
				w.file = f
			}
			return len(p), err
		}
		f, err := openAppendRegular(w.path)
		if err != nil {
			return len(p), err
		}
		w.file = f
		w.curSize = 0
	}
	n, err := w.file.Write(clean)
	if n > 0 {
		w.curSize += int64(n)
	}
	if err != nil {
		return len(p), err
	}
	return len(p), nil
}

func (w *rotatingLogWriter) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}
