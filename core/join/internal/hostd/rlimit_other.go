//go:build !unix

package hostd

func currentNofileLimit() uint64 {
	return 1024
}
