package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/ip75/whitenoise/internal/proxy"
)

type serverCmd struct {
	Listen    string `name:"listen" short:"l" default:"0.0.0.0:7443" help:"Address to listen on (host:port)."`
	Key       string `arg:""    help:"PSK as 64 hex chars. Generate with 'genkey'."`
	Transport string `short:"T" default:"tcp" enum:"tcp,udp" help:"Transport protocol: tcp or udp."`
	Timeout   int    `short:"t" default:"30"  help:"Read/write timeout per operation, seconds."`
	Verbose   bool   `short:"v" help:"Enable debug logging."`
}

func (s *serverCmd) Run() error {
	key, err := parseKey(s.Key)
	if err != nil {
		return err
	}

	level := slog.LevelInfo
	if s.Verbose {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg := proxy.ServerConfig{
		ListenAddr:     s.Listen,
		Key:            key,
		TimeoutSeconds: s.Timeout,
	}

	switch s.Transport {
	case "tcp":
		slog.Info("server starting", "transport", "tcp", "addr", s.Listen)
		return proxy.NewServer(cfg).Run(ctx)
	case "udp":
		slog.Info("server starting", "transport", "udp", "addr", s.Listen)
		return proxy.NewUDPServer(cfg).Run(ctx)
	default:
		return fmt.Errorf("unknown transport: %s", s.Transport)
	}
}
