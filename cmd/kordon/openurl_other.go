//go:build !windows

package main

func openExternalURL(raw string) error {
	return nil
}
