package appconfig

import (
	"encoding/json"
	"os"

	"github.com/ip75/whitenoise/internal/routing"
)

// Config is the root JSON configuration used by `build.ps1` and `whitenoise client --config`.
type Config struct {
	// ServerListen is where the server binds (server-side setting).
	// Example: "0.0.0.0:8443".
	ServerListen string `json:"serverListen"`

	// ClientListen is where the local SOCKS5 proxy binds (client-side setting).
	// Example: "127.0.0.1:1080".
	ClientListen string `json:"clientListen"`

	// ServerAddr is what the client dials to reach the server (client-side setting).
	// Example: "example.com:8443" or "203.0.113.10:8443".
	ServerAddr string `json:"serverAddr"`

	// Transport selects proxy transport between client and server: "tcp" or "udp".
	Transport string `json:"transport"`

	// Timeout is read/write timeout per operation (seconds).
	Timeout int `json:"timeout"`

	// BufferSize is the client copy buffer size (bytes) used for TCP data pumps.
	// If <= 0, default is 32768 (32 KiB).
	BufferSize int `json:"bufferSize"`

	// Verbose enables debug logging when true.
	Verbose bool `json:"verbose"`

	// PskKey is the pre-shared key (64 hex chars) shared between client and server.
	PskKey string `json:"pskKey"`

	// Routing is optional client-side routing (Xray-style, simplified).
	Routing *routing.Config `json:"routing"`
}

func LoadConfig(file string) (*Config, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return ParseConfig(data)
}

// ParseConfig unmarshals JSON into Config.
func ParseConfig(data []byte) (*Config, error) {
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// ClientListenOrDefault returns client SOCKS address (top-level clientListen).
func (c *Config) ClientListenOrDefault() string {
	if c.ClientListen != "" {
		return c.ClientListen
	}
	return "127.0.0.1:1080"
}

// ServerAddrOrDefault returns remote server address.
func (c *Config) ServerAddrOrDefault() string {
	return c.ServerAddr
}

// TransportOrDefault returns tcp or udp.
func (c *Config) TransportOrDefault() string {
	if t := c.Transport; t != "" {
		return t
	}
	return "tcp"
}

// TimeoutOrDefault returns timeout seconds.
func (c *Config) TimeoutOrDefault() int {
	if c.Timeout > 0 {
		return c.Timeout
	}

	return 30
}
