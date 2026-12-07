//go:build windows

package scanner

import "syscall"

// Winsock error codes. The syscall package's ECONNREFUSED and friends are
// placeholder values on Windows and never match what connectex returns.
const (
	errnoConnRefused = syscall.Errno(10061) // WSAECONNREFUSED
	errnoHostUnreach = syscall.Errno(10065) // WSAEHOSTUNREACH
	errnoNetUnreach  = syscall.Errno(10051) // WSAENETUNREACH
	errnoAccess      = syscall.Errno(10013) // WSAEACCES: local firewall or policy
)

// errnoPerm has no separate Winsock code; WSAEACCES covers both.
const errnoPerm = errnoAccess
