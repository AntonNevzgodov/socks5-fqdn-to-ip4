package socks5

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
)

const (
	Version5 = 0x05

	MethodNoAuth       = 0x00
	MethodUserPass     = 0x02
	MethodNoAcceptable = 0xff

	UserPassVersion     = 0x01
	AuthStatusSuccess   = 0x00
	AuthStatusFailure   = 0x01
	CmdConnect          = 0x01
	CmdBind             = 0x02
	CmdUDPAssociate     = 0x03
	AtypIPv4            = 0x01
	AtypDomain          = 0x03
	AtypIPv6            = 0x04
	RepSucceeded        = 0x00
	RepGeneralFailure   = 0x01
	RepConnNotAllowed   = 0x02
	RepNetworkUnreach   = 0x03
	RepHostUnreachable  = 0x04
	RepConnectionRefuse = 0x05
	RepTTLExpired       = 0x06
	RepCommandNotSupp   = 0x07
	RepAddrTypeNotSupp  = 0x08
)

var ErrAddressTypeNotSupported = errors.New("address type not supported")

type Addr struct {
	Type byte
	Host string
	Port uint16
}

func (a Addr) String() string {
	return net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port)))
}

func ZeroAddr() Addr {
	return Addr{
		Type: AtypIPv4,
		Host: "0.0.0.0",
		Port: 0,
	}
}

func AddrFromIP(ip net.IP, port uint16) (Addr, error) {
	if ipv4 := ip.To4(); ipv4 != nil {
		return Addr{Type: AtypIPv4, Host: ipv4.String(), Port: port}, nil
	}
	if ipv6 := ip.To16(); ipv6 != nil {
		return Addr{Type: AtypIPv6, Host: ipv6.String(), Port: port}, nil
	}
	return Addr{}, fmt.Errorf("invalid IP address")
}

func WriteGreeting(w io.Writer, methods []byte) error {
	if len(methods) == 0 || len(methods) > 255 {
		return fmt.Errorf("invalid method count: %d", len(methods))
	}

	header := []byte{Version5, byte(len(methods))}
	if _, err := w.Write(header); err != nil {
		return err
	}

	_, err := w.Write(methods)
	return err
}

func ReadGreeting(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	if header[0] != Version5 {
		return nil, fmt.Errorf("unexpected SOCKS version: %d", header[0])
	}
	if header[1] == 0 {
		return nil, fmt.Errorf("client offered no authentication methods")
	}

	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(r, methods); err != nil {
		return nil, err
	}
	return methods, nil
}

func WriteMethodSelection(w io.Writer, method byte) error {
	_, err := w.Write([]byte{Version5, method})
	return err
}

func ReadMethodSelection(r io.Reader) (byte, error) {
	var resp [2]byte
	if _, err := io.ReadFull(r, resp[:]); err != nil {
		return 0, err
	}
	if resp[0] != Version5 {
		return 0, fmt.Errorf("unexpected SOCKS version: %d", resp[0])
	}
	return resp[1], nil
}

func WriteUserPassAuth(w io.Writer, username, password string) error {
	if len(username) > 255 || len(password) > 255 {
		return fmt.Errorf("username/password exceed RFC 1929 size limit")
	}

	if _, err := w.Write([]byte{UserPassVersion, byte(len(username))}); err != nil {
		return err
	}
	if _, err := io.WriteString(w, username); err != nil {
		return err
	}
	if _, err := w.Write([]byte{byte(len(password))}); err != nil {
		return err
	}
	_, err := io.WriteString(w, password)
	return err
}

func ReadUserPassAuth(r io.Reader) (string, string, error) {
	var version [1]byte
	if _, err := io.ReadFull(r, version[:]); err != nil {
		return "", "", err
	}
	if version[0] != UserPassVersion {
		return "", "", fmt.Errorf("unexpected username/password auth version: %d", version[0])
	}

	username, err := readLengthPrefixedString(r)
	if err != nil {
		return "", "", err
	}
	password, err := readLengthPrefixedString(r)
	if err != nil {
		return "", "", err
	}

	return username, password, nil
}

func WriteUserPassStatus(w io.Writer, status byte) error {
	_, err := w.Write([]byte{UserPassVersion, status})
	return err
}

func ReadUserPassStatus(r io.Reader) (byte, error) {
	var resp [2]byte
	if _, err := io.ReadFull(r, resp[:]); err != nil {
		return 0, err
	}
	if resp[0] != UserPassVersion {
		return 0, fmt.Errorf("unexpected username/password auth version: %d", resp[0])
	}
	return resp[1], nil
}

func ReadRequest(r io.Reader) (byte, Addr, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, Addr{}, err
	}
	if header[0] != Version5 {
		return 0, Addr{}, fmt.Errorf("unexpected SOCKS version: %d", header[0])
	}
	if header[2] != 0x00 {
		return 0, Addr{}, fmt.Errorf("unexpected reserved byte: %d", header[2])
	}

	addr, err := readAddr(r, header[3])
	if err != nil {
		return 0, Addr{}, err
	}
	return header[1], addr, nil
}

func WriteRequest(w io.Writer, cmd byte, addr Addr) error {
	if _, err := w.Write([]byte{Version5, cmd, 0x00}); err != nil {
		return err
	}
	return writeAddr(w, addr)
}

func ReadReply(r io.Reader) (byte, Addr, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, Addr{}, err
	}
	if header[0] != Version5 {
		return 0, Addr{}, fmt.Errorf("unexpected SOCKS version: %d", header[0])
	}
	if header[2] != 0x00 {
		return 0, Addr{}, fmt.Errorf("unexpected reserved byte: %d", header[2])
	}

	addr, err := readAddr(r, header[3])
	if err != nil {
		return 0, Addr{}, err
	}
	return header[1], addr, nil
}

func WriteReply(w io.Writer, rep byte, addr Addr) error {
	if _, err := w.Write([]byte{Version5, rep, 0x00}); err != nil {
		return err
	}
	return writeAddr(w, addr)
}

func readLengthPrefixedString(r io.Reader) (string, error) {
	var size [1]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return "", err
	}

	value := make([]byte, int(size[0]))
	if _, err := io.ReadFull(r, value); err != nil {
		return "", err
	}
	return string(value), nil
}

func readAddr(r io.Reader, atyp byte) (Addr, error) {
	switch atyp {
	case AtypIPv4:
		var raw [4]byte
		if _, err := io.ReadFull(r, raw[:]); err != nil {
			return Addr{}, err
		}
		port, err := readPort(r)
		if err != nil {
			return Addr{}, err
		}
		return Addr{Type: AtypIPv4, Host: net.IP(raw[:]).String(), Port: port}, nil
	case AtypIPv6:
		var raw [16]byte
		if _, err := io.ReadFull(r, raw[:]); err != nil {
			return Addr{}, err
		}
		port, err := readPort(r)
		if err != nil {
			return Addr{}, err
		}
		return Addr{Type: AtypIPv6, Host: net.IP(raw[:]).String(), Port: port}, nil
	case AtypDomain:
		host, err := readLengthPrefixedString(r)
		if err != nil {
			return Addr{}, err
		}
		port, err := readPort(r)
		if err != nil {
			return Addr{}, err
		}
		return Addr{Type: AtypDomain, Host: host, Port: port}, nil
	default:
		return Addr{}, ErrAddressTypeNotSupported
	}
}

func writeAddr(w io.Writer, addr Addr) error {
	switch addr.Type {
	case AtypIPv4:
		ip := net.ParseIP(addr.Host)
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("invalid IPv4 address: %q", addr.Host)
		}
		if _, err := w.Write([]byte{AtypIPv4}); err != nil {
			return err
		}
		if _, err := w.Write(ip.To4()); err != nil {
			return err
		}
	case AtypIPv6:
		ip := net.ParseIP(addr.Host)
		if ip == nil || ip.To4() != nil || ip.To16() == nil {
			return fmt.Errorf("invalid IPv6 address: %q", addr.Host)
		}
		if _, err := w.Write([]byte{AtypIPv6}); err != nil {
			return err
		}
		if _, err := w.Write(ip.To16()); err != nil {
			return err
		}
	case AtypDomain:
		if len(addr.Host) == 0 || len(addr.Host) > 255 {
			return fmt.Errorf("invalid domain length: %d", len(addr.Host))
		}
		if _, err := w.Write([]byte{AtypDomain, byte(len(addr.Host))}); err != nil {
			return err
		}
		if _, err := io.WriteString(w, addr.Host); err != nil {
			return err
		}
	default:
		return ErrAddressTypeNotSupported
	}

	return writePort(w, addr.Port)
}

func readPort(r io.Reader) (uint16, error) {
	var raw [2]byte
	if _, err := io.ReadFull(r, raw[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(raw[:]), nil
}

func writePort(w io.Writer, port uint16) error {
	var raw [2]byte
	binary.BigEndian.PutUint16(raw[:], port)
	_, err := w.Write(raw[:])
	return err
}
