package cmd

// Root is the top-level CLI definition.
// kong reflects on this struct to build the command tree.
var Root struct {
	Genkey genkeyCmd `cmd:"" help:"Generate a random 32-byte PSK and print it as hex."`
	Server serverCmd `cmd:"" help:"Run the proxy server."`
	Client clientCmd `cmd:"" help:"Run a local SOCKS5 proxy that tunnels through the server."`
}
