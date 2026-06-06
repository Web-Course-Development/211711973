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

const (
	socks5Version = 0x05
	authNone      = 0x00
	authUserPass  = 0x02
	authNoAccept  = 0xFF

	userPassVersion = 0x01
	authSuccess     = 0x00
	authFailure     = 0x01

	cmdConnect = 0x01

	atypIPv4   = 0x01
	atypDomain = 0x03

	repSuccess         = 0x00
	repGeneralFailure  = 0x01
	repConnRefused     = 0x05
	repCmdNotSupported = 0x07
	repAddrNotSupp     = 0x08
)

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
		go handleConnection(conn)
	}
}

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

func negotiateAuth(conn net.Conn) error {
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return fmt.Errorf("reading greeting header: %w", err)
	}
	if header[0] != socks5Version {
		return fmt.Errorf("unsupported SOCKS version: %d", header[0])
	}

	nMethods := int(header[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return fmt.Errorf("reading methods: %w", err)
	}

	proxyUser := os.Getenv("PROXY_USER")
	requireAuth := proxyUser != ""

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

	if _, err := conn.Write([]byte{socks5Version, selectedMethod}); err != nil {
		return fmt.Errorf("writing method selection: %w", err)
	}
	if selectedMethod == authNoAccept {
		return fmt.Errorf("no acceptable auth method")
	}

	if selectedMethod == authUserPass {
		if err := authenticateUserPass(conn, proxyUser, os.Getenv("PROXY_PASS")); err != nil {
			return err
		}
	}

	return nil
}

func authenticateUserPass(conn net.Conn, wantUser, wantPass string) error {
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return fmt.Errorf("reading auth header: %w", err)
	}
	if header[0] != userPassVersion {
		return fmt.Errorf("unsupported auth sub-negotiation version: %d", header[0])
	}

	uname := make([]byte, header[1])
	if _, err := io.ReadFull(conn, uname); err != nil {
		return fmt.Errorf("reading username: %w", err)
	}

	plenBuf := make([]byte, 1)
	if _, err := io.ReadFull(conn, plenBuf); err != nil {
		return fmt.Errorf("reading password length: %w", err)
	}
	passwd := make([]byte, plenBuf[0])
	if _, err := io.ReadFull(conn, passwd); err != nil {
		return fmt.Errorf("reading password: %w", err)
	}

	if string(uname) == wantUser && string(passwd) == wantPass {
		_, err := conn.Write([]byte{userPassVersion, authSuccess})
		return err
	}

	conn.Write([]byte{userPassVersion, authFailure})
	return fmt.Errorf("invalid credentials")
}

func handleConnect(conn net.Conn) (net.Conn, error) {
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

	atyp := header[3]
	var host string

	switch atyp {
	case atypIPv4:
		addr := make([]byte, 4)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return nil, fmt.Errorf("reading IPv4 address: %w", err)
		}
		host = net.IP(addr).String()

	case atypDomain:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return nil, fmt.Errorf("reading domain length: %w", err)
		}
		domain := make([]byte, lenBuf[0])
		if _, err := io.ReadFull(conn, domain); err != nil {
			return nil, fmt.Errorf("reading domain: %w", err)
		}
		host = string(domain)

	default:
		sendReply(conn, repAddrNotSupp)
		return nil, fmt.Errorf("unsupported address type: %d", atyp)
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return nil, fmt.Errorf("reading port: %w", err)
	}
	port := binary.BigEndian.Uint16(portBuf)
	targetAddr := fmt.Sprintf("%s:%d", host, port)

	target, err := net.Dial("tcp", targetAddr)
	if err != nil {
		sendReply(conn, repConnRefused)
		return nil, fmt.Errorf("dialing %s: %w", targetAddr, err)
	}

	if err := sendReply(conn, repSuccess); err != nil {
		target.Close()
		return nil, fmt.Errorf("sending reply: %w", err)
	}

	return target, nil
}

func sendReply(conn net.Conn, rep byte) error {
	reply := []byte{
		socks5Version, rep, 0x00,
		atypIPv4, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00,
	}
	_, err := conn.Write(reply)
	return err
}

func relay(client, target net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	copy := func(dst, src net.Conn) {
		defer wg.Done()
		io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}

	go copy(target, client)
	go copy(client, target)
	wg.Wait()
}
