package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

type smGetter struct{ c *secretsmanager.Client }

func (s smGetter) Get(ctx context.Context, id, stage string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	in := &secretsmanager.GetSecretValueInput{SecretId: aws.String(id)}
	if stage != "" {
		in.VersionStage = aws.String(stage)
	}
	out, err := s.c.GetSecretValue(ctx, in)
	if err != nil {
		return "", err
	}
	if out.SecretString == nil {
		return "", errors.New("secret has no string value")
	}
	return *out.SecretString, nil
}

func ifaceIPv4(name string) (net.IP, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			return n.IP, nil
		}
	}
	return nil, fmt.Errorf("no IPv4 on %s", name)
}

func waitIface(ctx context.Context, name string) (net.IP, bool) {
	for {
		ip, err := ifaceIPv4(name)
		if err == nil {
			return ip, true
		}
		slog.Warn("waiting for interface", "iface", name, "err", err)
		select {
		case <-ctx.Done():
			return nil, false
		case <-time.After(5 * time.Second):
		}
	}
}

// certReloader serves the certificate certbot's deploy hook copies in, picking up renewals without a restart.
type certReloader struct {
	certPath, keyPath string
	every             time.Duration
	mu                sync.Mutex
	cert              *tls.Certificate
	mtime, checked    time.Time
}

func (c *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cert != nil && time.Since(c.checked) < c.every {
		return c.cert, nil
	}
	c.checked = time.Now()
	st, err := os.Stat(c.certPath)
	if err == nil && c.cert != nil && st.ModTime().Equal(c.mtime) {
		return c.cert, nil
	}
	var kp tls.Certificate
	if err == nil {
		kp, err = tls.LoadX509KeyPair(c.certPath, c.keyPath)
	}
	if err != nil {
		if c.cert != nil {
			slog.Warn("tls certificate reload failed, serving previous", "err", err)
			return c.cert, nil
		}
		slog.Error("tls certificate unavailable", "err", err)
		return nil, err
	}
	c.cert, c.mtime = &kp, st.ModTime()
	slog.Info("tls certificate loaded", "subject", kp.Leaf.Subject.CommonName, "not_after", kp.Leaf.NotAfter)
	return c.cert, nil
}

// allowListener drops connections from addresses that no developer is bound to, before any TLS or HTTP work.
type allowListener struct {
	net.Listener
	allow func(netip.Addr) bool
}

func (l allowListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
		if err == nil && l.allow(ap.Addr().Unmap()) {
			return c, nil
		}
		slog.Warn("public connection refused", "peer", c.RemoteAddr().String())
		c.Close()
	}
}

// getSecret prints one secret to stdout; used on the host to feed the NetBird setup key to `netbird up`.
func getSecret(region, id string) {
	cfg, err := config.LoadDefaultConfig(context.Background(), config.WithRegion(region))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	v, err := smGetter{secretsmanager.NewFromConfig(cfg)}.Get(context.Background(), id, "")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Print(v)
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "get-secret" {
		getSecret("us-east-1", os.Args[2])
		return
	}
	iface := flag.String("iface", "wt0", "interface whose IPv4 to listen on with plain HTTP (NetBird)")
	listen := flag.String("listen", "", "explicit plain HTTP listen address; overrides -iface")
	port := flag.Int("port", 8080, "plain HTTP listen port")
	publicIface := flag.String("public-iface", "", "interface for the TLS listener for dev machines; empty disables it")
	publicPort := flag.Int("public-port", 443, "TLS listen port")
	tlsCert := flag.String("tls-cert", "/etc/llm-gate/tls/fullchain.pem", "TLS certificate chain")
	tlsKey := flag.String("tls-key", "/etc/llm-gate/tls/privkey.pem", "TLS private key")
	region := flag.String("region", "us-east-1", "AWS region of Secrets Manager")
	prefix := flag.String("prefix", "llm-gate", "Secrets Manager name prefix")
	every := flag.Duration("refresh", time.Minute, "config refresh interval")
	cwGroup := flag.String("cwlogs-group", "", "CloudWatch Logs group that also receives every log line; empty disables shipping")
	objectsTable := flag.String("objects-table", "llm-gate-objects", "DynamoDB table recording which developer owns each OpenAI file and batch")
	flag.Parse()

	awsCfg, err := config.LoadDefaultConfig(context.Background(), config.WithRegion(*region))
	if err != nil {
		fmt.Fprintln(os.Stderr, "aws config:", err)
		os.Exit(1)
	}
	logOut := io.Writer(os.Stdout)
	if *cwGroup != "" {
		shipper := newCWShipper(cloudwatchlogs.NewFromConfig(awsCfg), *cwGroup, cwStreamName(time.Now()), 10000)
		logOut = io.MultiWriter(os.Stdout, shipper)
		// Shipping outlives the signal context so lines logged during shutdown still get flushed.
		shipCtx, stopShipping := context.WithCancel(context.Background())
		go shipper.Run(shipCtx)
		defer func() {
			stopShipping()
			<-shipper.Done()
		}()
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(logOut, nil)))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Minute,
	}
	g := NewGate(smGetter{secretsmanager.NewFromConfig(awsCfg)}, *prefix, defaultProviders(), transport)
	g.owners = newDynamoOwners(dynamodb.NewFromConfig(awsCfg), *objectsTable)

	for {
		err := g.refresh(ctx)
		if err == nil {
			break
		}
		slog.Error("initial config load failed", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
	go g.refreshLoop(ctx, *every)
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				g.logHealth()
			}
		}
	}()

	var wg sync.WaitGroup
	serve := func(name, explicit, ifname string, port int, tlsCfg *tls.Config, allow func(netip.Addr) bool) {
		defer wg.Done()
		addr := explicit
		if addr == "" {
			ip, ok := waitIface(ctx, ifname)
			if !ok {
				return
			}
			addr = net.JoinHostPort(ip.String(), fmt.Sprint(port))
		}
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			slog.Error("listen", "listener", name, "err", err)
			os.Exit(1)
		}
		if allow != nil {
			ln = allowListener{Listener: ln, allow: allow}
		}
		srv := &http.Server{
			Handler:           g,
			TLSConfig:         tlsCfg,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    64 << 10,
		}
		go func() {
			<-ctx.Done()
			sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_ = srv.Shutdown(sctx)
		}()
		slog.Info("listening", "listener", name, "addr", addr, "tls", tlsCfg != nil)
		if tlsCfg != nil {
			err = srv.ServeTLS(ln, "", "")
		} else {
			err = srv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("serve", "listener", name, "err", err)
			os.Exit(1)
		}
	}

	wg.Add(1)
	go serve("netbird", *listen, *iface, *port, nil, nil)
	if *publicIface != "" {
		cr := &certReloader{certPath: *tlsCert, keyPath: *tlsKey, every: time.Minute}
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: cr.GetCertificate}
		wg.Add(1)
		go serve("public", "", *publicIface, *publicPort, tlsCfg, g.publicAllowed)
	}
	wg.Wait()
}
