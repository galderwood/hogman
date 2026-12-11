//go:build cgo && hogman_mobile_cabi

package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"
import "unsafe"

func takeAndFree(p *C.char) string {
	if p == nil {
		return ""
	}
	defer hogman_free(p)
	return C.GoString(p)
}

func callParseLink(raw string) string {
	cs := C.CString(raw)
	defer C.free(unsafe.Pointer(cs))
	return takeAndFree(hogman_parse_link(cs))
}

func callListPens(dir string) string {
	cs := C.CString(dir)
	defer C.free(unsafe.Pointer(cs))
	return takeAndFree(hogman_list_pens(cs))
}

func callStatus() string {
	return takeAndFree(hogman_status())
}

func callStopTunnel() string {
	return takeAndFree(hogman_stop_tunnel())
}

func callUpdateNetwork(dnsJSON string, linkChanged bool) string {
	cs := C.CString(dnsJSON)
	defer C.free(unsafe.Pointer(cs))
	lc := C.int(0)
	if linkChanged {
		lc = 1
	}
	return takeAndFree(hogman_update_network(cs, lc))
}

func callLeave(dir string, key []byte, zone string, force bool) string {
	cDir := C.CString(dir)
	defer C.free(unsafe.Pointer(cDir))
	cZone := C.CString(zone)
	defer C.free(unsafe.Pointer(cZone))
	var keyPtr *C.uint8_t
	if len(key) > 0 {
		keyPtr = (*C.uint8_t)(unsafe.Pointer(&key[0]))
	}
	f := C.int(0)
	if force {
		f = 1
	}
	return takeAndFree(hogman_leave(cDir, keyPtr, C.size_t(len(key)), cZone, f))
}

func callPenLockCall(dir string, key []byte, zone, op, reqJSON string) string {
	cDir := C.CString(dir)
	defer C.free(unsafe.Pointer(cDir))
	cZone := C.CString(zone)
	defer C.free(unsafe.Pointer(cZone))
	cOp := C.CString(op)
	defer C.free(unsafe.Pointer(cOp))
	cReq := C.CString(reqJSON)
	defer C.free(unsafe.Pointer(cReq))
	var keyPtr *C.uint8_t
	if len(key) > 0 {
		keyPtr = (*C.uint8_t)(unsafe.Pointer(&key[0]))
	}
	return takeAndFree(hogman_pen_lock_call(cDir, keyPtr, C.size_t(len(key)), cZone, cOp, cReq))
}

func callIsDebugBuild() int {
	return int(hogman_is_debug_build())
}

func testCopyStateKey(b []byte) ([]byte, error) {
	if b == nil {
		return copyStateKey(nil, 32)
	}
	var ptr *C.uint8_t
	if len(b) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&b[0]))
	}
	return copyStateKey(ptr, C.size_t(len(b)))
}
