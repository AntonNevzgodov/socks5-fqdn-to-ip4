# socks5-fqdn-to-ip4

Small SOCKS5 proxy that resolves hostname targets locally with IPv4 preference and forwards TCP `CONNECT` requests to another SOCKS5 proxy.

## Behavior

- Forwards username/password credentials when authenticating to the upstream SOCKS5 proxy.
- Resolves hostname targets locally and prefers IPv4 when available.
- Falls back to IPv6 only when no IPv4 address is available.
- Rejects `UDP ASSOCIATE` and any command other than `CONNECT`.

## Run

For rotating IP requests
```bash
./socks5-fqdn-to-ip4-linux-x86 -listen 127.0.0.1:1080 -upstream proxy.geonode.io:11000
```

For sticky sessions
```bash
./socks5-fqdn-to-ip4-linux-x86 -listen 127.0.0.1:1080 -upstream proxy.geonode.io:12000
```
## Use
Now instead of
```bash
curl -U geonode_username:pass -x socks5h://proxy.geonode.io:11000 https://example.com
```
you can use
```bash
curl -U geonode_username:pass -x socks5h://localhost:1080 https://example.com
```
