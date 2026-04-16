package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"socks5-fqdn-to-ip4/internal/proxy"
	"socks5-fqdn-to-ip4/internal/resolver"
	"syscall"
	"time"
)

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:1080", "address to listen on")
	upstreamAddr := flag.String("upstream", "", "upstream SOCKS5 proxy address")
	dialTimeout := flag.Duration("dial-timeout", 10*time.Second, "timeout for DNS resolution and upstream dial")
	flag.Parse()

	if *upstreamAddr == "" {
		log.Fatal("missing required -upstream flag")
	}

	listener, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()

	server := proxy.Server{
		UpstreamAddr: *upstreamAddr,
		DialTimeout:  *dialTimeout,
		Resolver:     resolver.PreferIPv4{},
		Logger:       log.Default(),
	}

	log.Printf("listening on %s, upstream %s", *listenAddr, *upstreamAddr)

	if err := server.Serve(listener); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Fatalf("serve: %v", err)
	}
}
