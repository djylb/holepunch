//go:build linux && (386 || amd64 || arm)

package tcpsock

// syscall omits SO_REUSEPORT on these Linux architectures (asm-generic/socket.h).
const reusePort = 0x0f
