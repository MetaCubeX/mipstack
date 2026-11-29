//go:build with_low_memory

package mipstack

// Low-memory builds tighten idle TCP storage retention and the default
// per-socket UDP receive queue capacity while preserving on-demand allocation,
// active TCP flow control, automatic window growth, and explicit Config or
// socket overrides.
const (
	// tcpFitSmallSendSpare avoids filling an undersized small spare when a
	// larger first write would otherwise overflow into a full later chunk.
	tcpFitSmallSendSpare = true
	// tcpReadChunkRetain keeps short receive bursts reusable while releasing
	// larger drained slice-header arrays earlier.
	tcpReadChunkRetain = 32
	// tcpSendChunkInitial reduces idle first-write backing on quiet
	// connections. Later live chunks still use tcpSendChunkMinimum so packet
	// construction remains scatter-bounded.
	tcpSendChunkInitial = 1024
	// tcpReusableSendChunkLimit retains at most one 16 KiB acknowledged send
	// chunk; larger chunks are released after draining.
	tcpReusableSendChunkLimit = 16 * 1024
	// udpDefaultReceiveCapacity bounds default per-socket queued UDP datagrams
	// to 256 KiB instead of 4 MiB so many stalled UDP/QUIC sockets cannot
	// exhaust tight process memory limits unless explicitly overridden.
	udpDefaultReceiveCapacity = 256 * 1024
)
