package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/ip75/whitenoise/internal/appconfig"
	"github.com/ip75/whitenoise/internal/proxy"
	"github.com/ip75/whitenoise/internal/routing"
)

type clientCmd struct {
	Config string `name:"config" short:"c" optional:"" type:"path" help:"JSON config (addresses, pskKey, routing)."`

	Listen    string `name:"listen" short:"l" optional:"" help:"Local SOCKS5 listen address."`
	Server    string `arg:"" optional:"" help:"Remote proxy server (host:port); optional if set in config file."`
	Key       string `arg:"" optional:"" help:"PSK as 64 hex chars; optional if set in config file."`
	Transport string `short:"T" optional:"" enum:"tcp,udp" default:"tcp" help:"Transport protocol: tcp or udp."`
	Timeout   int    `short:"t" default:"0" help:"Read/write timeout per operation, seconds (0 = use config or default 30)."`
	Verbose   bool   `short:"v" help:"Enable debug logging."`
}

func (c *clientCmd) Run() error {
	// Defaults
	listen := "127.0.0.1:1080"
	transport := "tcp"
	timeout := 30
	bufferSize := 0
	verbose := c.Verbose
	server := strings.TrimSpace(c.Server)
	keyHex := strings.TrimSpace(c.Key)
	var routeCfg *routing.Config

	if c.Config != "" {
		f, err := appconfig.LoadConfig(c.Config)
		if err != nil {
			return fmt.Errorf("config: %w", err)
		}

		// Apply config as base — CLI flags override below
		listen = f.ClientListenOrDefault()
		if f.ServerAddr != "" {
			server = f.ServerAddr
		}
		if f.PskKey != "" {
			keyHex = f.PskKey
		}
		if f.Transport != "" {
			transport = f.TransportOrDefault()
		}
		if f.Timeout > 0 {
			timeout = f.TimeoutOrDefault()
		}
		bufferSize = f.BufferSize
		if f.Verbose {
			verbose = true
		}
		routeCfg = f.Routing
	}

	// CLI overrides config — only when explicitly provided
	if strings.TrimSpace(c.Listen) != "" {
		listen = c.Listen
	}
	if strings.TrimSpace(c.Server) != "" {
		server = c.Server
	}
	if strings.TrimSpace(c.Key) != "" {
		keyHex = c.Key
	}
	if c.Transport != "" {
		transport = c.Transport
	}
	if c.Timeout > 0 {
		timeout = c.Timeout
	}

	if keyHex == "" {
		return fmt.Errorf("PSK is required (CLI or config pskKey)")
	}
	if server == "" {
		return fmt.Errorf("remote server address is required (CLI or config serverAddr)")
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

	eng, err := routing.NewEngine(routeCfg)
	if err != nil {
		return err
	}

	cfg := proxy.ClientConfig{
		ListenAddr:     listen,
		ServerAddr:     server,
		Key:            key,
		TimeoutSeconds: timeout,
		BufferSize:     bufferSize,
		Routing:        eng,
	}

	switch transport {
	case "tcp":
		slog.Info("client starting", "transport", "tcp", "socks5", listen, "server", server)
		return proxy.NewClient(cfg).Run(ctx)
	case "udp":
		slog.Info("client starting", "transport", "udp", "socks5", listen, "server", server)
		return proxy.NewUDPClient(cfg).Run(ctx)
	default:
		return fmt.Errorf("unknown transport: %s", transport)
	}
}
