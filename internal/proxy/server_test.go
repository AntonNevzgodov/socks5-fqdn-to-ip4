package proxy_test

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"socks5-fqdn-to-ip4/internal/proxy"
	"socks5-fqdn-to-ip4/internal/socks5"
	"testing"
	"time"
)

type staticResolver struct {
	ip  net.IP
	err error
}

func (r staticResolver) ResolveIP(context.Context, string) (net.IP, error) {
	return r.ip, r.err
}

type upstreamRequest struct {
	Username string
	Password string
	Addr     socks5.Addr
}

func TestServerForwardsCredentialsAndResolvedIPv4Target(t *testing.T) {
	t.Parallel()

	upstreamAddr, requestCh := startFakeUpstream(t, true)
	proxyAddr := startProxy(t, proxy.Server{
		UpstreamAddr: upstreamAddr,
		DialTimeout:  2 * time.Second,
		Resolver:     staticResolver{ip: net.ParseIP("198.51.100.20")},
		Logger:       log.New(io.Discard, "", 0),
	})

	client := dialClient(t, proxyAddr)
	authenticateClient(t, client, "alice", "wonderland")

	if err := socks5.WriteRequest(client, socks5.CmdConnect, socks5.Addr{
		Type: socks5.AtypDomain,
		Host: "example.test",
		Port: 443,
	}); err != nil {
		t.Fatalf("WriteRequest() error = %v", err)
	}

	rep, _, err := socks5.ReadReply(client)
	if err != nil {
		t.Fatalf("ReadReply() error = %v", err)
	}
	if rep != socks5.RepSucceeded {
		t.Fatalf("ReadReply() rep = %#x, want %#x", rep, socks5.RepSucceeded)
	}

	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatalf("client.Write() error = %v", err)
	}

	echo := make([]byte, 4)
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatalf("io.ReadFull() error = %v", err)
	}
	if got, want := string(echo), "ping"; got != want {
		t.Fatalf("echo = %q, want %q", got, want)
	}

	got := <-requestCh
	if got.Username != "alice" || got.Password != "wonderland" {
		t.Fatalf("forwarded credentials = %#v, want alice/wonderland", got)
	}
	if got.Addr.Type != socks5.AtypIPv4 || got.Addr.Host != "198.51.100.20" || got.Addr.Port != 443 {
		t.Fatalf("upstream target = %#v, want IPv4 198.51.100.20:443", got.Addr)
	}
}

func TestServerFallsBackToIPv6WhenResolverReturnsOnlyIPv6(t *testing.T) {
	t.Parallel()

	upstreamAddr, requestCh := startFakeUpstream(t, false)
	proxyAddr := startProxy(t, proxy.Server{
		UpstreamAddr: upstreamAddr,
		DialTimeout:  2 * time.Second,
		Resolver:     staticResolver{ip: net.ParseIP("2001:db8::44")},
		Logger:       log.New(io.Discard, "", 0),
	})

	client := dialClient(t, proxyAddr)
	authenticateClient(t, client, "bob", "secret")

	if err := socks5.WriteRequest(client, socks5.CmdConnect, socks5.Addr{
		Type: socks5.AtypDomain,
		Host: "ipv6-only.test",
		Port: 8443,
	}); err != nil {
		t.Fatalf("WriteRequest() error = %v", err)
	}

	rep, _, err := socks5.ReadReply(client)
	if err != nil {
		t.Fatalf("ReadReply() error = %v", err)
	}
	if rep != socks5.RepSucceeded {
		t.Fatalf("ReadReply() rep = %#x, want %#x", rep, socks5.RepSucceeded)
	}

	got := <-requestCh
	if got.Addr.Type != socks5.AtypIPv6 || got.Addr.Host != "2001:db8::44" || got.Addr.Port != 8443 {
		t.Fatalf("upstream target = %#v, want IPv6 2001:db8::44:8443", got.Addr)
	}
}

func TestServerRejectsUDPAssociate(t *testing.T) {
	t.Parallel()

	proxyAddr := startProxy(t, proxy.Server{
		UpstreamAddr: "127.0.0.1:9",
		DialTimeout:  2 * time.Second,
		Logger:       log.New(io.Discard, "", 0),
	})

	client := dialClient(t, proxyAddr)
	authenticateClient(t, client, "carol", "pw")

	if err := socks5.WriteRequest(client, socks5.CmdUDPAssociate, socks5.Addr{
		Type: socks5.AtypIPv4,
		Host: "0.0.0.0",
		Port: 0,
	}); err != nil {
		t.Fatalf("WriteRequest() error = %v", err)
	}

	rep, _, err := socks5.ReadReply(client)
	if err != nil {
		t.Fatalf("ReadReply() error = %v", err)
	}
	if rep != socks5.RepCommandNotSupp {
		t.Fatalf("ReadReply() rep = %#x, want %#x", rep, socks5.RepCommandNotSupp)
	}
}

func startProxy(t *testing.T, server proxy.Server) string {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.Serve(listener)
	}()

	t.Cleanup(func() {
		_ = listener.Close()
		if err := <-errCh; err != nil && !errors.Is(err, net.ErrClosed) {
			t.Fatalf("proxy serve error: %v", err)
		}
	})

	return listener.Addr().String()
}

func startFakeUpstream(t *testing.T, echo bool) (string, <-chan upstreamRequest) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}

	requestCh := make(chan upstreamRequest, 1)
	errCh := make(chan error, 1)

	go func() {
		defer close(requestCh)

		conn, err := listener.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()

		methods, err := socks5.ReadGreeting(conn)
		if err != nil {
			errCh <- err
			return
		}
		if !contains(methods, socks5.MethodUserPass) {
			errCh <- errors.New("username/password method not offered")
			return
		}
		if err := socks5.WriteMethodSelection(conn, socks5.MethodUserPass); err != nil {
			errCh <- err
			return
		}

		username, password, err := socks5.ReadUserPassAuth(conn)
		if err != nil {
			errCh <- err
			return
		}
		if err := socks5.WriteUserPassStatus(conn, socks5.AuthStatusSuccess); err != nil {
			errCh <- err
			return
		}

		cmd, addr, err := socks5.ReadRequest(conn)
		if err != nil {
			errCh <- err
			return
		}
		if cmd != socks5.CmdConnect {
			errCh <- errors.New("unexpected upstream command")
			return
		}

		requestCh <- upstreamRequest{
			Username: username,
			Password: password,
			Addr:     addr,
		}

		if err := socks5.WriteReply(conn, socks5.RepSucceeded, socks5.ZeroAddr()); err != nil {
			errCh <- err
			return
		}

		if !echo {
			errCh <- nil
			return
		}

		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			errCh <- err
			return
		}
		if _, err := conn.Write(buf); err != nil {
			errCh <- err
			return
		}

		errCh <- nil
	}()

	t.Cleanup(func() {
		_ = listener.Close()
		if err := <-errCh; err != nil && !errors.Is(err, net.ErrClosed) {
			t.Fatalf("upstream server error: %v", err)
		}
	})

	return listener.Addr().String(), requestCh
}

func dialClient(t *testing.T, addr string) net.Conn {
	t.Helper()

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("net.DialTimeout() error = %v", err)
	}

	t.Cleanup(func() {
		_ = conn.Close()
	})

	return conn
}

func authenticateClient(t *testing.T, conn net.Conn, username, password string) {
	t.Helper()

	if err := socks5.WriteGreeting(conn, []byte{socks5.MethodUserPass}); err != nil {
		t.Fatalf("WriteGreeting() error = %v", err)
	}

	method, err := socks5.ReadMethodSelection(conn)
	if err != nil {
		t.Fatalf("ReadMethodSelection() error = %v", err)
	}
	if method != socks5.MethodUserPass {
		t.Fatalf("ReadMethodSelection() = %#x, want %#x", method, socks5.MethodUserPass)
	}

	if err := socks5.WriteUserPassAuth(conn, username, password); err != nil {
		t.Fatalf("WriteUserPassAuth() error = %v", err)
	}

	status, err := socks5.ReadUserPassStatus(conn)
	if err != nil {
		t.Fatalf("ReadUserPassStatus() error = %v", err)
	}
	if status != socks5.AuthStatusSuccess {
		t.Fatalf("ReadUserPassStatus() = %#x, want %#x", status, socks5.AuthStatusSuccess)
	}
}

func contains(values []byte, target byte) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
