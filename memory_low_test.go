//go:build with_low_memory

package mipstack

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
)

func TestLowMemoryTCPBufferRetention(t *testing.T) {
	// Tiny write followed by 1200 B write drops the 1 KiB spare for one fitted chunk.
	var fitted tcpSendBuffer
	fitted.append([]byte{1})
	fitted.acknowledge(1)
	payload := bytes.Repeat([]byte{0x43}, 1200)
	fitted.append(payload)
	if len(fitted.chunks) != 1 || cap(fitted.chunks[0].storage) != len(payload) || fitted.spare != nil {
		t.Fatalf("unexpected fitted layout: chunks=%d cap=%d spare=%d", len(fitted.chunks), cap(fitted.chunks[0].storage), cap(fitted.spare))
	}

	// Acknowledge bursts cap retained send spare at 16 KiB while preserving scatter bounds.
	var capped tcpSendBuffer
	burst := bytes.Repeat([]byte{0x6b}, 32<<10)
	for i := 0; i < 3; i++ {
		capped.append(burst)
		capped.acknowledge(len(burst))
	}
	if cap(capped.spare) > 16<<10 {
		t.Fatalf("retained send spare = %d, want <= %d", cap(capped.spare), 16<<10)
	}

	var scatter tcpSendBuffer
	scatter.append(bytes.Repeat([]byte{0x11}, tcpSendChunkInitial))
	for i := 0; i < 5; i++ {
		scatter.append(bytes.Repeat([]byte{0x22}, tcpSendChunkMinimum))
	}
	var view tcpPayloadView
	scatter.view(tcpSendChunkInitial-1, 65495, &view)
	if view.size != 65495 || view.count > tcpPayloadViewMaximumChunks {
		t.Fatalf("scatter view size=%d count=%d (max=%d)", view.size, view.count, tcpPayloadViewMaximumChunks)
	}

	rb := tcpReadBuffer{chunks: make([][]byte, 0, 48)}
	for i := 0; i < 48; i++ {
		rb.append([]byte{byte(i)})
	}
	buf := make([]byte, 48)
	rb.read(buf, len(buf), nil)
	if cap(rb.chunks) > 32 {
		t.Fatalf("drained read metadata cap = %d, want <= 32", cap(rb.chunks))
	}
}

func TestLowMemoryUDPDefaultReceiveCapacity(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.151")
	stack, err := New(Config{LocalAddresses: []netip.Prefix{netip.PrefixFrom(addr, 32)}})
	if err != nil {
		t.Fatal(err)
	}
	if err = stack.Start(); err != nil {
		t.Fatal(err)
	}
	defer stack.Close()

	conn, err := stack.ListenUDP(context.Background(), "udp4", netip.AddrPortFrom(addr, 51001))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	udpConn := conn.(*UDPConn)
	if got := udpConn.Info().ReceiveQueueCapacity; got != 256*1024 {
		t.Fatalf("default UDP receive capacity = %d, want %d", got, 256*1024)
	}
	if err = udpConn.SetReadBuffer(512 * 1024); err != nil {
		t.Fatal(err)
	}
	if got := udpConn.Info().ReceiveQueueCapacity; got != 512*1024 {
		t.Fatalf("SetReadBuffer override = %d, want %d", got, 512*1024)
	}
}
