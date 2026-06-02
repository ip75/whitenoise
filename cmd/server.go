package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/ip75/whitenoise/internal/appconfig"
	"github.com/ip75/whitenoise/internal/proxy"
)

type serverCmd struct {
	Config    string `name:"config" short:"c" optional:"" type:"path" help:"JSON config file."`
	Listen    string `name:"listen" short:"l" optional:"" help:"Address to listen on (host:port)."`
	Key       string `arg:"" optional:"" help:"PSK as 64 hex chars. Generate with 'genkey'."`
	Transport string `short:"T" default:"tcp" enum:"tcp,udp" help:"Transport protocol: tcp or udp."`
	Timeout   int    `short:"t" default:"0" help:"Read/write timeout per operation, seconds (0 = use config or default 30)."`
	Verbose   bool   `short:"v" help:"Enable debug logging."`
}

func (s *serverCmd) Run() error {
	listen := "0.0.0.0:7443"
	transport := "tcp"
	timeout := 30
	verbose := s.Verbose
	keyHex := s.Key

	if s.Config != "" {
		f, err := appconfig.LoadConfig(s.Config)
		if err != nil {
			return fmt.Errorf("config: %w", err)
		}
		// Apply config values as base
		if f.ServerListen != "" {
			listen = f.ServerListen
		}
		if f.PskKey != "" && keyHex == "" {
			keyHex = f.PskKey
		}
		if f.Transport != "" {
			transport = f.TransportOrDefault()
		}
		if f.Timeout > 0 {
			timeout = f.TimeoutOrDefault()
		}
		if f.Verbose {
			verbose = true
		}
	}

	// CLI flags override config
	if s.Listen != "" {
		listen = s.Listen
	}
	if s.Transport != "tcp" {
		transport = s.Transport
	}
	if s.Timeout > 0 {
		timeout = s.Timeout
	}

	if keyHex == "" {
		return fmt.Errorf("PSK is required (CLI or config pskKey)")
	}

	key, err := parseKey(keyHex)
	if err != nil {
		return err
	}

	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg := proxy.ServerConfig{
		ListenAddr:     listen,
		Key:            key,
		TimeoutSeconds: timeout,
	}

	switch transport {
	case "tcp":
		slog.Info("server starting", "transport", "tcp", "addr", listen)
		return proxy.NewServer(cfg).Run(ctx)
	case "udp":
		slog.Info("server starting", "transport", "udp", "addr", listen)
		srv, serr := proxy.NewUDPServer(cfg)
		if serr != nil {
			return fmt.Errorf("udp server init: %w", serr)
		}
		return srv.Run(ctx)
	default:
		return fmt.Errorf("unknown transport: %s", transport)
	}
}
