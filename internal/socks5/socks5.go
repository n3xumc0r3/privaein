// Package socks5 implements the small part of RFC 1928 Serein-style networking needs:
// TCP CONNECT and UDP ASSOCIATE, with optional username/password auth (RFC 1929).
// Everything runs on plain stdlib; no CGo.
package socks5

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	cmdConnect      = 0x01
	cmdUDPAssociate = 0x03
	atypIPv4        = 0x01
	atypDomain      = 0x03
	atypIPv6        = 0x04
)

// Errors surfaced to callers; messages stay short and never include credentials.
var (
	ErrAuthRequired  = errors.New("socks5: proxy requires a username and password")
	ErrAuthRejected  = errors.New("socks5: authentication rejected")
	ErrRejected      = errors.New("socks5: request rejected by proxy")
	ErrUnsupported   = errors.New("socks5: unsupported proxy reply")
	ErrBadProxyReply = errors.New("socks5: malformed proxy reply")
)

// Options control a single handshake. Credentials may be nil.
type Options struct {
	Username string
	Password string
	Timeout  time.Duration
}

// splitHostPort accepts "[v6]:p", "host:p" and returns the host without brackets.
func splitHostPort(addr string) (string, string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", "", err
	}
	return strings.Trim(host, "[]"), port, nil
}

// addressBytes encodes a target for a SOCKS5 request; a domain keeps ATYP 3 so a
// socks5h-style proxy resolves it remotely.
func addressBytes(host string, port uint16) ([]byte, error) {
	var out []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, atypIPv4)
			out = append(out, v4...)
		} else {
			out = append(out, atypIPv6)
			out = append(out, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("socks5: hostname length out of range")
		}
		out = append(out, atypDomain, byte(len(host)))
		out = append(out, host...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], port)
	return append(out, portBytes[:]...), nil
}

// negotiate performs greeting and method selection, then RFC 1929 auth when chosen.
func negotiate(conn net.Conn, opts Options) error {
	deadline := time.Now()
	if opts.Timeout > 0 {
		deadline = deadline.Add(opts.Timeout)
	}
	_ = conn.SetDeadline(deadline)
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	greeting := []byte{0x05, 0x01, 0x00}
	if opts.Username != "" {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	}
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("socks5: greeting write: %w", err)
	}
	head := make([]byte, 2)
	if _, err := readFull(conn, head); err != nil {
		return fmt.Errorf("socks5: greeting read: %w", err)
	}
	if head[0] != 0x05 {
		return ErrBadProxyReply
	}
	switch head[1] {
	case 0x00:
		return nil
	case 0x02:
		if opts.Username == "" {
			return ErrAuthRequired
		}
		if len(opts.Username) > 255 || len(opts.Password) > 255 {
			return errors.New("socks5: credentials too long")
		}
		auth := make([]byte, 0, 3+len(opts.Username)+len(opts.Password))
		auth = append(auth, 0x01, byte(len(opts.Username)))
		auth = append(auth, opts.Username...)
		auth = append(auth, byte(len(opts.Password)))
		auth = append(auth, opts.Password...)
		if _, err := conn.Write(auth); err != nil {
			return fmt.Errorf("socks5: auth write: %w", err)
		}
		reply := make([]byte, 2)
		if _, err := readFull(conn, reply); err != nil {
			return fmt.Errorf("socks5: auth read: %w", err)
		}
		if reply[1] != 0x00 {
			return ErrAuthRejected
		}
		return nil
	default:
		return ErrAuthRejected
	}
}

// readReply parses the address after a command reply header.
func readReply(conn net.Conn) (net.IP, uint16, error) {
	head := make([]byte, 4)
	if _, err := readFull(conn, head); err != nil {
		return nil, 0, fmt.Errorf("socks5: reply read: %w", err)
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		return nil, 0, ErrRejected
	}
	var (
		addr net.IP
		port [2]byte
	)
	switch head[3] {
	case atypIPv4:
		v4 := make([]byte, 4)
		if _, err := readFull(conn, v4); err != nil {
			return nil, 0, ErrBadProxyReply
		}
		addr = v4
	case atypIPv6:
		v6 := make([]byte, 16)
		if _, err := readFull(conn, v6); err != nil {
			return nil, 0, ErrBadProxyReply
		}
		addr = v6
	case atypDomain:
		length := make([]byte, 1)
		if _, err := readFull(conn, length); err != nil {
			return nil, 0, ErrBadProxyReply
		}
		domain := make([]byte, length[0])
		if _, err := readFull(conn, domain); err != nil {
			return nil, 0, ErrBadProxyReply
		}
		return nil, 0, ErrUnsupported
	default:
		return nil, 0, ErrUnsupported
	}
	if _, err := readFull(conn, port[:]); err != nil {
		return nil, 0, ErrBadProxyReply
	}
	return addr, binary.BigEndian.Uint16(port[:]), nil
}

// DialConnect opens a TCP tunnel to target through the proxy at proxyAddr
// ("host:port"). The returned connection is ready for payload traffic.
func DialConnect(proxyAddr, target string, opts Options) (net.Conn, error) {
	d := net.Dialer{Timeout: opts.Timeout}
	conn, err := d.Dial("tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5: dial proxy: %w", err)
	}
	if err := negotiate(conn, opts); err != nil {
		_ = conn.Close()
		return nil, err
	}
	host, portText, err := splitHostPort(target)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5: bad target port: %w", err)
	}
	payload, err := addressBytes(host, uint16(port))
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	request := append([]byte{0x05, cmdConnect, 0x00}, payload...)
	if _, err := conn.Write(request); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5: connect write: %w", err)
	}
	// The bound address is irrelevant for CONNECT; the tunnel itself carries traffic.
	if _, _, err := readReply(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// UDPAssociation is a live RFC 1928 §7 media path: SendTo/ReadFrom wrap payloads in the
// SOCKS datagram header addressed to dst, and the proxy forwards to it. The association
// lives while the Control stream stays open; closing Control ends forwarding.
type UDPAssociation struct {
	// UDP is connected to the proxy's relay endpoint.
	UDP net.Conn
	// Control must stay open for the association to live; keep it referenced.
	Control net.Conn
	header  []byte
	inbound []byte
}

// AssociateUDP asks the proxy for a UDP relay and connects a local socket to it.
// dst is the single media target; every datagram is wrapped for it, like a
// connected socket. A wildcard reply (0.0.0.0) names the control connection's
// remote address.
func AssociateUDP(proxyAddr, dst string, opts Options) (*UDPAssociation, error) {
	d := net.Dialer{Timeout: opts.Timeout}
	control, err := d.Dial("tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5: dial proxy: %w", err)
	}
	if err := negotiate(control, opts); err != nil {
		_ = control.Close()
		return nil, err
	}
	// A wildcard client address (0.0.0.0:0) lets the proxy pick the local port.
	request := []byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := control.Write(request); err != nil {
		_ = control.Close()
		return nil, fmt.Errorf("socks5: associate write: %w", err)
	}
	relayIP, relayPort, err := readReply(control)
	if err != nil {
		_ = control.Close()
		return nil, err
	}
	if relayPort == 0 {
		_ = control.Close()
		return nil, errors.New("socks5: proxy offered no UDP relay port")
	}
	if relayIP == nil || relayIP.IsUnspecified() {
		remote := control.RemoteAddr().(*net.TCPAddr)
		relayIP = remote.IP
	}
	udp, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: relayIP, Port: int(relayPort)})
	if err != nil {
		_ = control.Close()
		return nil, fmt.Errorf("socks5: bind udp: %w", err)
	}
	host, portText, err := splitHostPort(dst)
	if err != nil {
		_ = udp.Close()
		_ = control.Close()
		return nil, err
	}
	port64, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		_ = udp.Close()
		_ = control.Close()
		return nil, fmt.Errorf("socks5: bad target port: %w", err)
	}
	header, err := addressBytes(host, uint16(port64))
	if err != nil {
		_ = udp.Close()
		_ = control.Close()
		return nil, err
	}
	full := make([]byte, 0, len(header)+3)
	full = append(full, 0, 0, 0) // RSV, FRAG=0: fragmentation is never requested
	full = append(full, header...)
	return &UDPAssociation{UDP: udp, Control: control, header: full, inbound: make([]byte, 2048)}, nil
}

// Write wraps data in the datagram header and sends it to the relay.
func (a *UDPAssociation) Write(data []byte) (int, error) {
	if len(a.header)+len(data) > 2048 {
		return 0, errors.New("socks5: datagram exceeds the bound")
	}
	buf := append(append(make([]byte, 0, len(a.header)+len(data)), a.header...), data...)
	if _, err := a.UDP.Write(buf); err != nil {
		return 0, err
	}
	return len(data), nil
}

// Read returns the payload of the next relay reply. Fragmented or malformed
// wrappers are dropped, matching voice media loss tolerance.
func (a *UDPAssociation) Read() ([]byte, error) {
	for {
		n, err := a.UDP.Read(a.inbound)
		if err != nil {
			return nil, err
		}
		if payload, ok := splitReply(a.inbound[:n]); ok {
			return payload, nil
		}
	}
}

// Close ends the association: the relay stops forwarding once the control
// stream closes. Both sockets are released.
func (a *UDPAssociation) Close() error {
	errUDP := a.UDP.Close()
	errControl := a.Control.Close()
	if errUDP != nil {
		return errUDP
	}
	return errControl
}

// splitReply validates an unfragmented reply header and returns its payload.
func splitReply(packet []byte) ([]byte, bool) {
	if len(packet) < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return nil, false
	}
	switch packet[3] {
	case atypIPv4:
		if len(packet) < 10 {
			return nil, false
		}
		return packet[10:], true
	case atypIPv6:
		if len(packet) < 22 {
			return nil, false
		}
		return packet[22:], true
	default:
		return nil, false
	}
}

func readFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}
