//go:build !windows

package hostd

func isUDPMsgTooLong(error) bool {
	return false
}
