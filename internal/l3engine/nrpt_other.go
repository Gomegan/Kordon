//go:build !windows

package l3engine

// DetectNRPTConflict is a no-op outside Windows.
func DetectNRPTConflict(host string) *NRPTMatch {
	return nil
}

// ListNRPTConflicts is a no-op outside Windows.
func ListNRPTConflicts() []NRPTMatch {
	return nil
}
