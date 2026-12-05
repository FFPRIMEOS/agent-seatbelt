package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type networkBroker struct {
	path     string
	address  string
	listener net.Listener
	closed   chan struct{}
	once     sync.Once
}

func startNetworkBroker() (networkBroker, error) {
	dir, err := os.MkdirTemp("", "seatbelt-broker-")
	if err != nil {
		return networkBroker{}, err
	}
	if err = os.Chmod(dir, 0700); err != nil {
		_ = os.RemoveAll(dir)
		return networkBroker{}, err
	}
	path := filepath.Join(dir, "proxy.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		_ = os.RemoveAll(dir)
		return networkBroker{}, err
	}
	_ = os.Chmod(path, 0600)
	broker := networkBroker{path: path, listener: listener, closed: make(chan struct{})}
	go broker.serve()
	return broker, nil
}

func startTCPNetworkBroker() (networkBroker, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return networkBroker{}, err
	}
	broker := networkBroker{address: listener.Addr().String(), listener: listener, closed: make(chan struct{})}
	go broker.serve()
	return broker, nil
}

func (b *networkBroker) close() {
	b.once.Do(func() {
		close(b.closed)
		_ = b.listener.Close()
		if b.path != "" {
			_ = os.RemoveAll(filepath.Dir(b.path))
		}
	})
}
func (b *networkBroker) serve() {
	for {
		conn, err := b.listener.Accept()
		if err != nil {
			select {
			case <-b.closed:
				return
			default:
				continue
			}
		}
		go serveAllowedProxy(conn)
	}
}

func serveAllowedProxy(client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(24 * time.Hour))
	reader := bufio.NewReader(client)
	request, err := http.ReadRequest(reader)
	if err != nil {
		return
	}
	host, port, err := requestHost(request)
	if err == nil {
		err = validatePublicHost(host)
	}
	if err != nil || !networkHostAllowed(host) {
		writeProxyError(client, http.StatusForbidden, "host is blocked by policy")
		return
	}
	if port != "80" && port != "443" {
		writeProxyError(client, http.StatusForbidden, "only HTTP and HTTPS ports are allowed")
		return
	}
	if request.Method == http.MethodConnect {
		if port != "443" {
			writeProxyError(client, http.StatusForbidden, "CONNECT is limited to HTTPS")
			return
		}
		upstream, err := connectUpstream(request, host, port)
		if err != nil {
			writeProxyError(client, http.StatusBadGateway, "upstream connection failed")
			return
		}
		defer upstream.Close()
		_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if buffered := reader.Buffered(); buffered > 0 {
			_, _ = io.CopyN(upstream, reader, int64(buffered))
		}
		tunnel(client, upstream)
		return
	}
	if err := validatePublicHost(host); err != nil {
		writeProxyError(client, http.StatusForbidden, "target resolves to a non-public address")
		return
	}
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment, ResponseHeaderTimeout: 30 * time.Second}
	request.URL.Scheme = "http"
	request.URL.Host = net.JoinHostPort(host, port)
	request.RequestURI = ""
	request.Close = true
	request.Header.Del("Proxy-Authorization")
	request.Header.Del("Proxy-Connection")
	response, err := transport.RoundTrip(request)
	if err != nil {
		writeProxyError(client, http.StatusBadGateway, "upstream connection failed")
		return
	}
	defer response.Body.Close()
	response.Close = true
	_ = response.Write(client)
}

func validatePublicHost(host string) error {
	ips := []net.IPAddr{}
	if ip := net.ParseIP(host); ip != nil {
		ips = append(ips, net.IPAddr{IP: ip})
	} else {
		resolved, err := net.DefaultResolver.LookupIPAddr(context.Background(), host)
		if err != nil {
			return err
		}
		ips = resolved
	}
	if len(ips) == 0 {
		return fmt.Errorf("host did not resolve")
	}
	for _, entry := range ips {
		ip := entry.IP
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("host resolves to a non-public address")
		}
	}
	return nil
}

func connectUpstream(request *http.Request, host, port string) (net.Conn, error) {
	target := net.JoinHostPort(host, port)
	if err := validatePublicHost(host); err != nil {
		return nil, err
	}
	request.URL.Scheme = "https"
	request.URL.Host = target
	proxyURL, err := http.ProxyFromEnvironment(request)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	if proxyURL == nil {
		return dialer.DialContext(request.Context(), "tcp", target)
	}
	conn, err := dialer.DialContext(request.Context(), "tcp", proxyURL.Host)
	if err != nil {
		return nil, err
	}
	if proxyURL.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: proxyURL.Hostname(), MinVersion: tls.VersionTLS12})
		if err = tlsConn.HandshakeContext(request.Context()); err != nil {
			conn.Close()
			return nil, err
		}
		conn = tlsConn
	}
	headers := ""
	if user := proxyURL.User; user != nil {
		password, _ := user.Password()
		headers = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user.Username()+":"+password)) + "\r\n"
	}
	if _, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", target, target, headers); err != nil {
		conn.Close()
		return nil, err
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		conn.Close()
		return nil, fmt.Errorf("upstream proxy denied CONNECT: %s", response.Status)
	}
	return conn, nil
}

func requestHost(r *http.Request) (string, string, error) {
	hostport := r.Host
	if r.Method != http.MethodConnect {
		hostport = r.URL.Host
		if hostport == "" {
			hostport = r.Host
		}
	}
	if hostport == "" {
		return "", "", fmt.Errorf("missing target host")
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
		if r.Method == http.MethodConnect || r.URL.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return "", "", fmt.Errorf("missing target host")
	}
	if port == "" {
		port = "80"
	}
	return host, port, nil
}
func networkHostAllowed(host string) bool {
	for _, pattern := range activePolicy.NetworkDeny {
		pattern = strings.ToLower(pattern)
		if pattern != "*" && (globMatch(pattern, host) || host == pattern || strings.HasSuffix(host, "."+pattern)) {
			return false
		}
	}
	for _, pattern := range activePolicy.NetworkAllow {
		pattern = strings.ToLower(pattern)
		if host == pattern || strings.HasSuffix(host, "."+pattern) || globMatch(pattern, host) {
			return true
		}
	}
	return false
}
func writeProxyError(w io.Writer, status int, reason string) {
	_, _ = fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", status, http.StatusText(status), len(reason), reason)
}
func tunnel(a, b net.Conn) {
	done := make(chan struct{}, 2)
	copyOne := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if tcp, ok := dst.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyOne(a, b)
	go copyOne(b, a)
	<-done
	_ = a.SetDeadline(time.Now())
	_ = b.SetDeadline(time.Now())
	<-done
}

func verifySandboxNetwork(proxyAddress string) error {
	proxy, err := net.DialTimeout("tcp", proxyAddress, 2*time.Second)
	if err != nil {
		return fmt.Errorf("sandbox cannot reach its local network broker: %w", err)
	}
	_ = proxy.Close()
	for _, target := range []string{"1.1.1.1:443", "8.8.8.8:443"} {
		conn, err := net.DialTimeout("tcp", target, 2*time.Second)
		if err == nil {
			_ = conn.Close()
			return fmt.Errorf("sandbox permits direct network access")
		}
	}
	return nil
}

func proxyRelayAndRun(socketPath string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("missing command")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	proxyAddress := listener.Addr().String()
	if err := verifySandboxNetwork(proxyAddress); err != nil {
		_ = listener.Close()
		return err
	}
	proxyURL := "http://" + proxyAddress
	closed := make(chan struct{})
	var connections sync.Map
	go func() {
		for {
			client, acceptErr := listener.Accept()
			if acceptErr != nil {
				select {
				case <-closed:
					return
				default:
					continue
				}
			}
			connections.Store(client, struct{}{})
			go func(client net.Conn) {
				defer connections.Delete(client)
				defer client.Close()
				broker, dialErr := net.DialTimeout("unix", socketPath, 5*time.Second)
				if dialErr != nil {
					return
				}
				defer broker.Close()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(broker, client); done <- struct{}{} }()
				go func() { _, _ = io.Copy(client, broker); done <- struct{}{} }()
				<-done
				_ = client.SetDeadline(time.Now())
				_ = broker.SetDeadline(time.Now())
				<-done
			}(client)
		}
	}()
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = proxyEnvironment(sandboxOnlineEnvironment(), proxyURL)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = cmd.Run()
	close(closed)
	_ = listener.Close()
	connections.Range(func(key, value any) bool { _ = key.(net.Conn).Close(); return true })
	return err
}
