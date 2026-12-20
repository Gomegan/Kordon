//go:build !windows

package gamefilter

type portOwnerResolver struct{}

func newPortOwnerResolver() *portOwnerResolver { return &portOwnerResolver{} }

func (r *portOwnerResolver) OwnerExe(srcPort uint16) string { return "" }
