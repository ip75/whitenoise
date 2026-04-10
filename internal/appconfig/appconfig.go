package appconfig

import (
	"encoding/json"

	"github.com/ip75/whitenoise/internal/routing"
)

// File is the root JSON object used by build.ps1 and optional --config for the client.
type File struct {
	ServerListen string         `json:"serverListen"`
	ClientListen string         `json:"clientListen"`
	ServerAddr   string         `json:"serverAddr"`
	Transport    string         `json:"transport"`
	Timeout      int            `json:"timeout"`
	Verbose      bool           `json:"verbose"`
	PskKey       string         `json:"pskKey"`
	Routing      *routing.Config `json:"routing"`
}

// ParseFile unmarshals JSON into File.
func ParseFile(data []byte) (*File, error) {
	var f File
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	return &f, nil
}

// ClientListenOrDefault returns client SOCKS address (top-level clientListen).
func (f *File) ClientListenOrDefault() string {
	if f.ClientListen != "" {
		return f.ClientListen
	}
	return "127.0.0.1:1080"
}

// ServerAddrOrDefault returns remote server address.
func (f *File) ServerAddrOrDefault() string {
	return f.ServerAddr
}

// TransportOrDefault returns tcp or udp.
func (f *File) TransportOrDefault() string {
	if t := f.Transport; t != "" {
		return t
	}
	return "tcp"
}

// TimeoutOrDefault returns timeout seconds.
func (f *File) TimeoutOrDefault() int {
	if f.Timeout > 0 {
		return f.Timeout
	}
	return 30
}
