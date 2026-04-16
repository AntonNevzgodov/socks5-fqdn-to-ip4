package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"socks5-fqdn-to-ip4/internal/socks5"
	"time"

	dnsresolver "socks5-fqdn-to-ip4/internal/resolver"
)

type IPResolver interface {
	ResolveIP(ctx context.Context, host string) (net.IP, error)
}

type Server struct {
	UpstreamAddr string
	DialTimeout  time.Duration
	Resolver     IPResolver
	Logger       *log.Logger
}

type credentials struct {
	Username string
	Password string
}

func (s Server) Serve(listener net.Listener) error {
	if s.UpstreamAddr == "" {
		return fmt.Errorf("upstream address is required")
	}

	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}

		go s.handleConn(conn)
	}
}

func (s Server) handleConn(client net.Conn) {
	defer client.Close()

	creds, err := s.negotiateClient(client)
	if err != nil {
		s.logf("client %s handshake failed: %v", client.RemoteAddr(), err)
		return
	}

	cmd, requestAddr, err := socks5.ReadRequest(client)
	if err != nil {
		if errors.Is(err, socks5.ErrAddressTypeNotSupported) {
			_ = socks5.WriteReply(client, socks5.RepAddrTypeNotSupp, socks5.ZeroAddr())
		}
		s.logf("client %s request read failed: %v", client.RemoteAddr(), err)
		return
	}

	if cmd != socks5.CmdConnect {
		_ = socks5.WriteReply(client, socks5.RepCommandNotSupp, socks5.ZeroAddr())
		s.logf("client %s requested unsupported command %#x", client.RemoteAddr(), cmd)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.timeout())
	defer cancel()

	targetAddr, err := s.resolveTarget(ctx, requestAddr)
	if err != nil {
		_ = socks5.WriteReply(client, socks5.RepHostUnreachable, socks5.ZeroAddr())
		s.logf("resolve %s failed: %v", requestAddr, err)
		return
	}

	upstream, bindAddr, rep, err := s.connectUpstream(ctx, creds, targetAddr)
	if err != nil {
		_ = socks5.WriteReply(client, rep, bindAddr)
		s.logf("upstream connect for %s failed: %v", targetAddr, err)
		return
	}
	defer upstream.Close()

	if err := socks5.WriteReply(client, socks5.RepSucceeded, bindAddr); err != nil {
		s.logf("write success reply to client %s failed: %v", client.RemoteAddr(), err)
		return
	}

	relay(client, upstream)
}

func (s Server) negotiateClient(client net.Conn) (credentials, error) {
	methods, err := socks5.ReadGreeting(client)
	if err != nil {
		return credentials{}, err
	}
	if !supportsMethod(methods, socks5.MethodUserPass) {
		if writeErr := socks5.WriteMethodSelection(client, socks5.MethodNoAcceptable); writeErr != nil {
			return credentials{}, writeErr
		}
		return credentials{}, fmt.Errorf("client did not offer username/password authentication")
	}

	if err := socks5.WriteMethodSelection(client, socks5.MethodUserPass); err != nil {
		return credentials{}, err
	}

	username, password, err := socks5.ReadUserPassAuth(client)
	if err != nil {
		return credentials{}, err
	}

	if err := socks5.WriteUserPassStatus(client, socks5.AuthStatusSuccess); err != nil {
		return credentials{}, err
	}

	return credentials{
		Username: username,
		Password: password,
	}, nil
}

func (s Server) resolveTarget(ctx context.Context, addr socks5.Addr) (socks5.Addr, error) {
	switch addr.Type {
	case socks5.AtypIPv4, socks5.AtypIPv6:
		return addr, nil
	case socks5.AtypDomain:
		resolver := s.Resolver
		if resolver == nil {
			resolver = dnsresolver.PreferIPv4{}
		}

		ip, err := resolver.ResolveIP(ctx, addr.Host)
		if err != nil {
			return socks5.Addr{}, err
		}
		return socks5.AddrFromIP(ip, addr.Port)
	default:
		return socks5.Addr{}, socks5.ErrAddressTypeNotSupported
	}
}

func (s Server) connectUpstream(ctx context.Context, creds credentials, target socks5.Addr) (net.Conn, socks5.Addr, byte, error) {
	dialer := net.Dialer{Timeout: s.timeout()}
	upstream, err := dialer.DialContext(ctx, "tcp", s.UpstreamAddr)
	if err != nil {
		return nil, socks5.ZeroAddr(), socks5.RepGeneralFailure, err
	}

	if err := socks5.WriteGreeting(upstream, []byte{socks5.MethodUserPass}); err != nil {
		_ = upstream.Close()
		return nil, socks5.ZeroAddr(), socks5.RepGeneralFailure, err
	}

	method, err := socks5.ReadMethodSelection(upstream)
	if err != nil {
		_ = upstream.Close()
		return nil, socks5.ZeroAddr(), socks5.RepGeneralFailure, err
	}
	if method != socks5.MethodUserPass {
		_ = upstream.Close()
		return nil, socks5.ZeroAddr(), socks5.RepGeneralFailure, fmt.Errorf("upstream selected auth method %#x", method)
	}

	if err := socks5.WriteUserPassAuth(upstream, creds.Username, creds.Password); err != nil {
		_ = upstream.Close()
		return nil, socks5.ZeroAddr(), socks5.RepGeneralFailure, err
	}

	authStatus, err := socks5.ReadUserPassStatus(upstream)
	if err != nil {
		_ = upstream.Close()
		return nil, socks5.ZeroAddr(), socks5.RepGeneralFailure, err
	}
	if authStatus != socks5.AuthStatusSuccess {
		_ = upstream.Close()
		return nil, socks5.ZeroAddr(), socks5.RepGeneralFailure, fmt.Errorf("upstream rejected forwarded credentials")
	}

	if err := socks5.WriteRequest(upstream, socks5.CmdConnect, target); err != nil {
		_ = upstream.Close()
		return nil, socks5.ZeroAddr(), socks5.RepGeneralFailure, err
	}

	rep, bindAddr, err := socks5.ReadReply(upstream)
	if err != nil {
		_ = upstream.Close()
		return nil, socks5.ZeroAddr(), socks5.RepGeneralFailure, err
	}
	if rep != socks5.RepSucceeded {
		_ = upstream.Close()
		return nil, bindAddr, rep, fmt.Errorf("upstream returned reply %#x", rep)
	}

	return upstream, bindAddr, socks5.RepSucceeded, nil
}

func (s Server) timeout() time.Duration {
	if s.DialTimeout <= 0 {
		return 10 * time.Second
	}
	return s.DialTimeout
}

func (s Server) logf(format string, args ...any) {
	if s.Logger != nil {
		s.Logger.Printf(format, args...)
	}
}

func supportsMethod(methods []byte, method byte) bool {
	for _, candidate := range methods {
		if candidate == method {
			return true
		}
	}
	return false
}

func relay(client, upstream net.Conn) {
	done := make(chan struct{}, 2)

	go func() {
		_, _ = io.Copy(upstream, client)
		closeWrite(upstream)
		done <- struct{}{}
	}()

	go func() {
		_, _ = io.Copy(client, upstream)
		closeWrite(client)
		done <- struct{}{}
	}()

	<-done
	<-done
}

func closeWrite(conn net.Conn) {
	type closeWriter interface {
		CloseWrite() error
	}

	if closer, ok := conn.(closeWriter); ok {
		_ = closer.CloseWrite()
	}
}
