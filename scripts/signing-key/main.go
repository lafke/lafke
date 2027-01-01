// Command signing-key generates an offline mldsa87-p521 key pair.
package main

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"

	"github.com/lafke/lafke/internal/signing"
)

func run(dir string) error {
	secret, public, err := signing.Generate()
	if err != nil {
		return err
	}
	defer clear(secret)
	if err = os.Mkdir(dir, 0700); err != nil {
		return err
	}
	for name, key := range map[string][]byte{"private": secret, "public": public} {
		path := filepath.Join(dir, name)
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(f, base64.StdEncoding.EncodeToString(key))
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}
func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: signing-key NEW_DIRECTORY")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
