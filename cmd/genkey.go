package cmd

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

type genkeyCmd struct{}

func (g *genkeyCmd) Run() error {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("generate key: %w", err)
	}
	fmt.Println(hex.EncodeToString(key))
	return nil
}
