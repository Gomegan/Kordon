//go:build !windows

package anticheat

func listProcessNamesLower() map[string]struct{} {
	return map[string]struct{}{}
}
