//go:build windows

package winsys

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	sidSYSTEM             = "S-1-5-18"
	sidAdministrators     = "S-1-5-32-544"
	sidUsers              = "S-1-5-32-545"
	sidEveryone           = "S-1-1-0"
	sidAuthenticatedUsers = "S-1-5-11"

	aceTypeAccessAllowed = 0
	fileDeleteChild      = 0x00000040
	// File write/modify access mask bits checked against non-admin principals.
	nonAdminWriteMask = windows.FILE_WRITE_DATA |
		windows.FILE_APPEND_DATA |
		windows.FILE_WRITE_EA |
		windows.FILE_WRITE_ATTRIBUTES |
		fileDeleteChild |
		windows.DELETE |
		windows.WRITE_DAC |
		windows.WRITE_OWNER |
		windows.GENERIC_WRITE |
		windows.GENERIC_ALL

	// Maximum size of a bounded ACE scan to prevent malformed ACL loops.
	maxACECount = 4096
)

var (
	dllSearchOnce sync.Once
	dllSearchErr  error
)

// EnableHardenedDLLSearch restricts default DLL resolution to System32, preventing
// DLL hijacking when Kordon.exe is launched from a user-writable directory (e.g., Downloads).
func EnableHardenedDLLSearch() error {
	dllSearchOnce.Do(func() {
		dllSearchErr = windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	})
	return dllSearchErr
}

// SystemBinary returns the canonical path under %SystemRoot%\System32 for a Windows tool
// (e.g. "netsh.exe", "sc.exe", `WindowsPowerShell\v1.0\powershell.exe`), avoiding PATH hijacking.
func SystemBinary(rel string) string {
	clean := filepath.Clean(rel)
	if dir, err := windows.GetSystemDirectory(); err == nil && dir != "" {
		return filepath.Join(dir, clean)
	}
	root := strings.TrimSpace(os.Getenv("SystemRoot"))
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", clean)
}

// IsElevated reports whether the current process token runs elevated (High/SYSTEM integrity).
func IsElevated() bool {
	tok := windows.GetCurrentProcessToken()
	return tok.IsElevated()
}

// CurrentUserSID returns the SID string of the current process token user.
func CurrentUserSID() (string, error) {
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String(), nil
}

// IsReparsePoint reports whether path has FILE_ATTRIBUTE_REPARSE_POINT set.
// Returns (false, nil) ONLY when the file/path does not exist; fails closed on all other errors.
func IsReparsePoint(path string) (bool, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return true, fmt.Errorf("empty path")
	}
	p, err := windows.UTF16PtrFromString(trimmed)
	if err != nil {
		return true, err
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return false, nil
		}
		return true, err
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, nil
}

// CheckNoReparseComponents verifies that no existing component of path (excluding drive root)
// is a symlink, NTFS junction, or other reparse point.
func CheckNoReparseComponents(path string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return fmt.Errorf("empty path")
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return err
	}
	clean := filepath.Clean(abs)
	vol := filepath.VolumeName(clean)
	rest := strings.TrimPrefix(clean, vol)
	rest = strings.TrimLeft(rest, `\/`)
	if rest == "" {
		return nil
	}
	parts := strings.Split(rest, string(filepath.Separator))
	cur := vol + string(filepath.Separator)
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		isRP, err := IsReparsePoint(cur)
		if err != nil {
			return fmt.Errorf("check reparse point %s: %w", cur, err)
		}
		if isRP {
			return fmt.Errorf("path component %s is a reparse point/symlink", cur)
		}
	}
	return nil
}

// IsAdminOrSystemOwner reports whether path's owner SID is BUILTIN\Administrators or NT AUTHORITY\SYSTEM.
func IsAdminOrSystemOwner(path string) (bool, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false, err
	}
	s := owner.String()
	return s == sidSYSTEM || s == sidAdministrators, nil
}

// FileOwnerSID returns the string SID of path's owner.
func FileOwnerSID(path string) (string, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return "", err
	}
	return owner.String(), nil
}

// EnsureAdminOnlyDir verifies no reparse points on dir's path, creates dir if missing,
// applies a protected DACL granting Full Control strictly to SYSTEM and Administrators,
// and ensures the owner is Administrators or SYSTEM when elevated.
func EnsureAdminOnlyDir(dir string) error {
	if err := CheckNoReparseComponents(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := CheckNoReparseComponents(dir); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return fmt.Errorf("build admin DACL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("extract admin DACL: %w", err)
	}
	if IsElevated() {
		ownerOK, oerr := IsAdminOrSystemOwner(dir)
		if oerr == nil && !ownerOK {
			// Reject pre-created non-empty directories owned by non-admin accounts (squatting protection).
			if entries, rerr := os.ReadDir(dir); rerr == nil && len(entries) > 0 {
				return fmt.Errorf("refusing untrusted non-empty directory %s owned by non-admin", dir)
			}
			adminSID, serr := windows.StringToSid(sidAdministrators)
			if serr == nil {
				_ = windows.SetNamedSecurityInfo(
					dir,
					windows.SE_FILE_OBJECT,
					windows.OWNER_SECURITY_INFORMATION,
					adminSID,
					nil,
					nil,
					nil,
				)
			}
		}
	}
	if err := windows.SetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		return fmt.Errorf("apply admin-only DACL on %s: %w", dir, err)
	}
	return nil
}

type aceAllowedLayout struct {
	Header   windows.ACE_HEADER
	Mask     uint32
	SidStart uint32
}

func aclAllowsNonAdminWrite(path string) (bool, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		// Null DACL grants Everyone full access.
		if dacl == nil && err == nil {
			return true, nil
		}
		return false, err
	}
	count := int(dacl.AceCount)
	if count > maxACECount {
		return true, fmt.Errorf("excessive ACE count %d", count)
	}
	for i := 0; i < count; i++ {
		var raw *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &raw); err != nil || raw == nil {
			continue
		}
		if raw.Header.AceType != aceTypeAccessAllowed {
			continue
		}
		if raw.Mask&nonAdminWriteMask == 0 {
			continue
		}
		ace := (*aceAllowedLayout)(unsafe.Pointer(raw))
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		sidStr := sid.String()
		switch sidStr {
		case sidUsers, sidEveryone, sidAuthenticatedUsers:
			return true, nil
		}
	}
	return false, nil
}

// IsPathWritableByNonAdmin reports whether path or its parent directory grants write/modify/delete
// access to BUILTIN\Users, Everyone, or Authenticated Users.
func IsPathWritableByNonAdmin(path string) (bool, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return true, err
	}
	w, err := aclAllowsNonAdminWrite(abs)
	if err != nil {
		return true, err
	}
	if w {
		return true, nil
	}
	parent := filepath.Dir(abs)
	if parent != abs {
		wp, perr := aclAllowsNonAdminWrite(parent)
		if perr != nil {
			return true, perr
		}
		if wp {
			return true, nil
		}
	}
	return false, nil
}

// AtomicWriteDurable verifies no reparse points on dir/target, writes to an exclusive temp file
// in dir, calls Sync(), and atomically replaces path via MoveFileExW(REPLACE_EXISTING|WRITE_THROUGH).
func AtomicWriteDurable(path string, data []byte, perm os.FileMode) error {
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	if err := CheckNoReparseComponents(dir); err != nil {
		return err
	}
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := CheckNoReparseComponents(dir); err != nil {
			return err
		}
	}
	isRP, err := IsReparsePoint(clean)
	if err != nil {
		return fmt.Errorf("check target %s: %w", clean, err)
	}
	if isRP {
		return fmt.Errorf("refusing to overwrite reparse point %s", clean)
	}

	tmpFile, err := os.CreateTemp(dir, ".kordon-*.tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}

	srcPtr, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	dstPtr, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(srcPtr, dstPtr, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return fmt.Errorf("MoveFileEx %s -> %s: %w", tmp, clean, err)
	}
	cleanup = false
	_ = perm
	return nil
}

// ReadFileBoundedNoReparse opens path with FILE_FLAG_OPEN_REPARSE_POINT, verifies via handle that
// it is a regular disk file (not a symlink/junction/pipe/device), and reads at most maxBytes.
func ReadFileBoundedNoReparse(path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("invalid maxBytes %d", maxBytes)
	}
	clean := filepath.Clean(path)
	if err := CheckNoReparseComponents(filepath.Dir(clean)); err != nil {
		return nil, err
	}
	p, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refusing reparse point %s", clean)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refusing directory %s", clean)
	}
	ft, err := windows.GetFileType(h)
	if err != nil || ft != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refusing non-disk file %s (type=%d)", clean, ft)
	}
	size := (int64(fi.FileSizeHigh) << 32) | int64(fi.FileSizeLow)
	if size > maxBytes {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("file %s exceeds max size (%d > %d)", clean, size, maxBytes)
	}

	f := os.NewFile(uintptr(h), clean)
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeded max size %d during read", clean, maxBytes)
	}
	return data, nil
}
