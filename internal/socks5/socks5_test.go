package socks5

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// fakeProxy imitates a SOCKS5 server: no-auth, CONNECT/UDP ASSOCIATE, one UDP relay.
func fakeProxy(t *testing.T) (proxyAddr string, relay *net.UDPConn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relay, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 64)
		n, _ := readFull(conn, buf[:2])
		if n != 2 {
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
		n, _ = readFull(conn, buf[:10])
		if n != 10 {
			return
		}
		relayPort := relay.LocalAddr().(*net.UDPAddr).Port
		reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(reply[8:], uint16(relayPort))
		if _, err := conn.Write(reply); err != nil {
			return
		}
		// Hold the control stream open; closing it would end the association.
		select {}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		_ = relay.Close()
	})
	return listener.Addr().String(), relay
}

func TestUDPAssociationWrapsTowardsTargetAndStripsReplies(t *testing.T) {
	proxyAddr, relay := fakeProxy(t)
	target := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 50000}
	assoc, err := AssociateUDP(proxyAddr, target.String(), Options{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer assoc.Control.Close()

	if _, err := assoc.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	wantHeader := []byte{0, 0, 0, 0x01, 203, 0, 113, 7, 0xC3, 0x50}
	buf := make([]byte, 64)
	_ = relay.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, client, err := relay.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:10], wantHeader) {
		t.Fatalf("wrapper header: got %v want %v", buf[:10], wantHeader)
	}
	if !bytes.Equal(buf[10:n], []byte("ping")) {
		t.Fatalf("payload: got %q", buf[10:n])
	}

	// Reply wrapped: payload only reaches the caller.
	reply := append(append([]byte{}, wantHeader...), []byte("pong")...)
	_ = relay.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := relay.WriteToUDP(reply, client); err != nil {
		t.Fatal(err)
	}
	_ = assoc.UDP.SetReadDeadline(time.Now().Add(5 * time.Second))
	payload, err := assoc.Read()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, []byte("pong")) {
		t.Fatalf("reply payload: got %q", payload)
	}

	// A fragmented wrapper is dropped, not surfaced as media.
	fragment := append([]byte{}, reply...)
	fragment[2] = 1
	if _, err := relay.WriteToUDP(fragment, client); err != nil {
		t.Fatal(err)
	}
	if _, err := relay.WriteToUDP(reply, client); err != nil {
		t.Fatal(err)
	}
	payload, err = assoc.Read()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, []byte("pong")) {
		t.Fatalf("after fragment: got %q", payload)
	}
}

func TestAddressBytesUsesDomainFormForNames(t *testing.T) {
	got, err := addressBytes("example.discord.media", 443)
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte{0x03, byte(len("example.discord.media"))}, []byte("example.discord.media")...)
	want = append(want, 0x01, 0xBB)
	if !bytes.Equal(got, want) {
		t.Fatalf("domain encoding: got %v want %v", got, want)
	}
}
