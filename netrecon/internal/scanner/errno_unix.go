//go:build !windows

package scanner

import "syscall"

const (
	errnoConnRefused = syscall.ECONNREFUSED
	errnoHostUnreach = syscall.EHOSTUNREACH
	errnoNetUnreach  = syscall.ENETUNREACH
	errnoAccess      = syscall.EACCES // local firewall rule (e.g. iptables REJECT)
	errnoPerm        = syscall.EPERM  // local firewall rule (e.g. iptables DROP on OUTPUT)
)
