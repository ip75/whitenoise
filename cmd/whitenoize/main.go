package main

import (
	"github.com/alecthomas/kong"

	"github.com/ip75/whitenoise/cmd"
)

func main() {
	ctx := kong.Parse(&cmd.Root,
		kong.Name("whitenoise"),
		kong.Description("XChaCha20-Poly1305 pre-shared key TCP/UDP proxy"),
		kong.UsageOnError(),
		kong.ConfigureHelp(kong.HelpOptions{Compact: true}),
	)
	ctx.FatalIfErrorf(ctx.Run())
}
