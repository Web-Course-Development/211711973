// Package main implements a SOCKS5 proxy server supporting the CONNECT command
// as defined in RFC 1928, with optional username/password authentication per RFC 1929.
//
// Usage:
//
//	./socks5-proxy -port 1080
//
// Authentication:
//
//	Set PROXY_USER and PROXY_PASS environment variables to enable username/password auth.
//	When PROXY_USER is unset, the proxy accepts no-auth connections.
//
// Supported address types:
//
//	IPv4 (ATYP=0x01) and domain names (ATYP=0x03). IPv6 is not supported.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
)

// SOCKS5 protocol constants (RFC 1928)
const (
	socks5Version = 0x05 // SOCKS protocol version 5

	// Authentication methods
	authNone     = 0x00 // No authentication required
	authUserPass = 0x02 // Username/password authentication (RFC 1929)
	authNoAccept = 0xFF // No acceptable authentication method

	// Username/password sub-negotiation (RFC 1929)
	userPassVersion = 0x01 // Sub-negotiation version (NOT 0x05)
	authSuccess     = 0x00 // Authentication succeeded
	authFailure     = 0x01 // Authentication failed

	// SOCKS5 commands
	cmdConnect = 0x01 // CONNECT command (only supported command)

	// Address types
	atypIPv4   = 0x01 // IPv4 address (4 bytes)
	atypDomain = 0x03 // Domain name (1-byte length + name)

	// Reply codes (RFC 1928, Section 6)
	repSuccess         = 0x00 // Request succeeded
	repGeneralFailure  = 0x01 // General SOCKS server failure
	repConnRefused     = 0x05 // Connection refused by target
	repCmdNotSupported = 0x07 // Command not supported
	repAddrNotSupp     = 0x08 // Address type not supported
)

// main starts the SOCKS5 proxy server on the specified port and accepts
// incoming TCP connections, spawning a goroutine per connection.
func main() {
	port := flag.Int("port", 1080, "Port to listen on")
	flag.Parse()

	addr := fmt.Sprintf(":%d", *port)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("Failed to listen on %s: %v", addr, err)
	}
	defer listener.Close()
	log.Printf("SOCKS5 proxy listening on %s", addr)

	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("Accept error: %v", err)
			continue
		}
		// Handle each connection concurrently in its own goroutine (R4)
		go handleConnection(conn)
	}
}

// handleConnection manages the full lifecycle of a single client connection:
// authentication negotiation, CONNECT request handling, and bidirectional relay.
func handleConnection(conn net.Conn) {
	defer conn.Close()

	if err := negotiateAuth(conn); err != nil {
		log.Printf("Auth negotiation failed: %v", err)
		return
	}

	target, err := handleConnect(conn)
	if err != nil {
		log.Printf("CONNECT failed: %v", err)
		return
	}
	defer target.Close()

	relay(conn, target)
}

// negotiateAuth performs the SOCKS5 method negotiation handshake (RFC 1928, §3).
//
// It reads the client greeting, selects an authentication method based on
// whether PROXY_USER is set, sends the server method selection response,
// and performs username/password sub-negotiation if required.
//
// Auth mode selection (R7, R8):
//   - PROXY_USER set → require username/password auth (0x02)
//   - PROXY_USER unset → accept no-auth (0x00)
func negotiateAuth(conn net.Conn) error {
	// Read VER + NMETHODS (2 bytes)
	// io.ReadFull is used throughout to guarantee we read exactly N bytes,
	// since TCP may deliver data in smaller chunks than requested.
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return fmt.Errorf("reading greeting header: %w", err)
	}
	if header[0] != socks5Version {
		return fmt.Errorf("unsupported SOCKS version: %d", header[0])
	}

	// Read the list of methods offered by the client
	nMethods := int(header[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return fmt.Errorf("reading methods: %w", err)
	}

	// Determine required auth mode from environment
	proxyUser := os.Getenv("PROXY_USER")
	requireAuth := proxyUser != ""

	// Select the best mutually supported method
	selectedMethod := byte(authNoAccept)
	for _, m := range methods {
		if requireAuth && m == authUserPass {
			selectedMethod = authUserPass
			break
		}
		if !requireAuth && m == authNone {
			selectedMethod = authNone
			break
		}
	}

	// Send server method selection response
	if _, err := conn.Write([]byte{socks5Version, selectedMethod}); err != nil {
		return fmt.Errorf("writing method selection: %w", err)
	}
	if selectedMethod == authNoAccept {
		return fmt.Errorf("no acceptable auth method")
	}

	// Perform username/password sub-negotiation if selected
	if selectedMethod == authUserPass {
		if err := authenticateUserPass(conn, proxyUser, os.Getenv("PROXY_PASS")); err != nil {
			return err
		}
	}

	return nil
}

// authenticateUserPass performs RFC 1929 username/password sub-negotiation.
//
// Protocol note: the version byte for this sub-protocol is 0x01, NOT 0x05.
// This is a separate sub-protocol defined in RFC 1929 and is a common source
// of implementation bugs.
//
// On success, sends [0x01, 0x00] to the client.
// On failure, sends [0x01, 0x01] and returns an error.
func authenticateUserPass(conn net.Conn, wantUser, wantPass string) error {
	// Read sub-negotiation VER + ULEN (2 bytes)
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return fmt.Errorf("reading auth header: %w", err)
	}
	if header[0] != userPassVersion {
		return fmt.Errorf("unsupported auth sub-negotiation version: %d", header[0])
	}

	// Read username (ULEN bytes)
	uname := make([]byte, header[1])
	if _, err := io.ReadFull(conn, uname); err != nil {
		return fmt.Errorf("reading username: %w", err)
	}

	// Read PLEN (1 byte) then password (PLEN bytes)
	plenBuf := make([]byte, 1)
	if _, err := io.ReadFull(conn, plenBuf); err != nil {
		return fmt.Errorf("reading password length: %w", err)
	}
	passwd := make([]byte, plenBuf[0])
	if _, err := io.ReadFull(conn, passwd); err != nil {
		return fmt.Errorf("reading password: %w", err)
	}

	// Validate credentials
	if string(uname) == wantUser && string(passwd) == wantPass {
		_, err := conn.Write([]byte{userPassVersion, authSuccess})
		return err
	}

	// Send failure response before returning error
	conn.Write([]byte{userPassVersion, authFailure}) //nolint
	return fmt.Errorf("invalid credentials")
}

// handleConnect reads and processes the SOCKS5 CONNECT request (RFC 1928, §4),
// dials the target server, and sends the appropriate reply to the client.
//
// Supported address types: IPv4 (0x01) and domain name (0x03).
// Returns the established connection to the target, or an error.
func handleConnect(conn net.Conn) (net.Conn, error) {
	// Read VER, CMD, RSV, ATYP (4 bytes)
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, fmt.Errorf("reading request header: %w", err)
	}
	if header[0] != socks5Version {
		return nil, fmt.Errorf("bad version in request: %d", header[0])
	}
	if header[1] != cmdConnect {
		sendReply(conn, repCmdNotSupported)
		return nil, fmt.Errorf("unsupported command: %d", header[1])
	}

	// Parse destination address based on address type
	atyp := header[3]
	var host string

	switch atyp {
	case atypIPv4:
		// IPv4: exactly 4 bytes
		addr := make([]byte, 4)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return nil, fmt.Errorf("reading IPv4 address: %w", err)
		}
		host = net.IP(addr).String()

	case atypDomain:
		// Domain: 1-byte length prefix followed by the domain name bytes
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return nil, fmt.Errorf("reading domain length: %w", err)
		}
		domain := make([]byte, lenBuf[0])
		if _, err := io.ReadFull(conn, domain); err != nil {
			return nil, fmt.Errorf("reading domain: %w", err)
		}
		// Go's net.Dial resolves domain names automatically
		host = string(domain)

	default:
		sendReply(conn, repAddrNotSupp)
		return nil, fmt.Errorf("unsupported address type: %d", atyp)
	}

	// Read destination port: 2 bytes, big-endian uint16
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return nil, fmt.Errorf("reading port: %w", err)
	}
	port := binary.BigEndian.Uint16(portBuf)
	targetAddr := fmt.Sprintf("%s:%d", host, port)

	// Dial the target server
	target, err := net.Dial("tcp", targetAddr)
	if err != nil {
		sendReply(conn, repConnRefused)
		return nil, fmt.Errorf("dialing %s: %w", targetAddr, err)
	}

	// Send success reply to client
	if err := sendReply(conn, repSuccess); err != nil {
		target.Close()
		return nil, fmt.Errorf("sending reply: %w", err)
	}

	return target, nil
}

// sendReply sends a SOCKS5 reply message to the client (RFC 1928, §6).
//
// For simplicity, BND.ADDR and BND.PORT are always zero, which is valid per RFC.
func sendReply(conn net.Conn, rep byte) error {
	reply := []byte{
		socks5Version, rep, 0x00,         // VER, REP, RSV
		atypIPv4, 0x00, 0x00, 0x00, 0x00, // ATYP + BND.ADDR (all zeros)
		0x00, 0x00,                        // BND.PORT (all zeros)
	}
	_, err := conn.Write(reply)
	return err
}

// relay copies data bidirectionally between client and target connections (R5).
//
// Two goroutines run concurrently, each copying in one direction using io.Copy.
// When one direction finishes (io.Copy returns), CloseWrite() is called on the
// destination to send a FIN packet, signaling EOF without closing the full
// connection — this allows the other direction to finish draining.
// A sync.WaitGroup ensures both goroutines complete before relay returns.
func relay(client, target net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	copy := func(dst, src net.Conn) {
		defer wg.Done()
		io.Copy(dst, src)
		// Half-close: signal EOF in this direction without closing the other
		if tc, ok := dst.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}

	go copy(target, client) // goroutine 1: client → target
	go copy(client, target) // goroutine 2: target → client
	wg.Wait()
}