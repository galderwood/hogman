//go:build !windows && !darwin && !linux

package nativehost

func stopRunningNativeHosts(_ string) int { return 0 }
