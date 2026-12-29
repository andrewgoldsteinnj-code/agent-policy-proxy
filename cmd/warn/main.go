// Command warn is a sample publisher for the threat-warning feed (D24). It
// stands in for a detector such as a honeypot: it makes a key pair and signs
// warnings. Keys are made at run time and never committed.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/warning"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "publish":
		err = publish(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "warn:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: warn keygen -kid ID -private FILE -keyring FILE [-ttl SEC] [-per-hour N]\n       warn publish -private FILE -kid ID -feed FILE -kind tool|agent -subject NAME -reason CODE [-ttl SEC] [-id ID]")
	os.Exit(2)
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	kid := fs.String("kid", "", "key id")
	priv := fs.String("private", "", "write the private key here (mode 0600)")
	ring := fs.String("keyring", "", "write a keyring with this one public key here")
	ttl := fs.Int("ttl", int(warning.DefaultMaxTTL/time.Second), "longest block this key may ask for, seconds")
	per := fs.Int("per-hour", warning.DefaultMaxPerHour, "most warnings per hour this key may publish")
	fs.Parse(args)
	if *kid == "" || *priv == "" || *ring == "" {
		usage()
	}
	pub, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*priv, []byte(base64.StdEncoding.EncodeToString(sk)+"\n"), 0o600); err != nil {
		return err
	}
	doc := map[string]any{"keys": []map[string]any{{
		"kid": *kid, "public_key": base64.StdEncoding.EncodeToString(pub),
		"max_ttl_seconds": *ttl, "max_per_hour": *per,
	}}}
	b, _ := json.MarshalIndent(doc, "", "  ")
	if _, err := warning.ParseKeyring(b); err != nil {
		return err
	}
	return os.WriteFile(*ring, append(b, '\n'), 0o644)
}

func publish(args []string) error {
	fs := flag.NewFlagSet("publish", flag.ExitOnError)
	priv := fs.String("private", "", "private key file from keygen")
	kid := fs.String("kid", "", "key id")
	feed := fs.String("feed", "", "feed file to append to")
	kind := fs.String("kind", "tool", "tool or agent")
	subj := fs.String("subject", "", "exact tool or agent name")
	reason := fs.String("reason", "", "short code, a-z 0-9 _")
	ttl := fs.Int("ttl", 300, "seconds the block lasts")
	id := fs.String("id", "", "warning id (default: made from the time)")
	fs.Parse(args)
	if *priv == "" || *kid == "" || *feed == "" || *subj == "" || *reason == "" {
		usage()
	}
	raw, err := os.ReadFile(*priv)
	if err != nil {
		return err
	}
	sk, err := base64.StdEncoding.DecodeString(string(trim(raw)))
	if err != nil || len(sk) != ed25519.PrivateKeySize {
		return fmt.Errorf("bad private key file")
	}
	now := time.Now()
	if *id == "" {
		*id = fmt.Sprintf("w-%d", now.UnixNano())
	}
	line, err := warning.Sign(ed25519.PrivateKey(sk), *kid, warning.Warning{
		ID: *id, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Duration(*ttl) * time.Second).Unix(),
		Kind: *kind, Subject: *subj, Reason: *reason,
	})
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*feed, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

func trim(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == ' ') {
		b = b[:len(b)-1]
	}
	return b
}
