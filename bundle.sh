#! /bin/bash
GOOS=darwin  GOARCH=arm64 go build -o ./dist/socks5-fqdn-to-ip4-darwin-arm64 ./cmd/socks5-fqdn-to-ip4
GOOS=windows GOARCH=amd64 go build -o ./dist/socks5-fqdn-to-ip4-windows-x86  ./cmd/socks5-fqdn-to-ip4
GOOS=linux   GOARCH=amd64 go build -o ./dist/socks5-fqdn-to-ip4-linux-x86    ./cmd/socks5-fqdn-to-ip4
zip ./dist/socks5-fqdn-to-ip4.zip ./dist/socks5-fqdn-to-ip4-* ./README.md