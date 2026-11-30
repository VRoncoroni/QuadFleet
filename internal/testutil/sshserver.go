package testutil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

// SSHServer is a minimal in-process SSH server that behaves like sshd with a
// forced command: every exec request is handed to Handler with the requested
// command (as $SSH_ORIGINAL_COMMAND would be).
type SSHServer struct {
	Addr    string
	HostKey ssh.PublicKey
	// ECDSAHostKey is a second host key offered by the server, like sshd
	// does with several key types.
	ECDSAHostKey ssh.PublicKey
	// ClientKeyFile is a private key accepted by the server.
	ClientKeyFile string
}

// StartSSHServer starts the server; it stops when the test ends.
func StartSSHServer(t testing.TB, handler func(cmd string, stdout io.Writer) int) *SSHServer {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	clientPub, clientPriv, _ := ed25519.GenerateKey(rand.Reader)
	authorized, _ := ssh.NewPublicKey(clientPub)
	block, err := ssh.MarshalPrivateKey(clientPriv, "test")
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), authorized.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, io.EOF
		},
	}
	cfg.AddHostKey(hostSigner)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecSigner, err := ssh.NewSignerFromKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AddHostKey(ecSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSSH(c, cfg, handler)
		}
	}()
	return &SSHServer{Addr: ln.Addr().String(), HostKey: hostSigner.PublicKey(), ECDSAHostKey: ecSigner.PublicKey(), ClientKeyFile: keyFile}
}

// HostKeyLine returns the host key in authorized_keys format.
func (s *SSHServer) HostKeyLine() string { return string(ssh.MarshalAuthorizedKey(s.HostKey)) }

func serveSSH(c net.Conn, cfg *ssh.ServerConfig, handler func(string, io.Writer) int) {
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		_ = c.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "only sessions")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer func() { _ = ch.Close() }()
			for req := range chReqs {
				if req.Type != "exec" {
					_ = req.Reply(false, nil)
					continue
				}
				var payload struct{ Command string }
				_ = ssh.Unmarshal(req.Payload, &payload)
				_ = req.Reply(true, nil)
				code := handler(payload.Command, ch)
				status := make([]byte, 4)
				binary.BigEndian.PutUint32(status, uint32(code)) // #nosec G115 -- exit codes are small
				_, _ = ch.SendRequest("exit-status", false, status)
				return
			}
		}()
	}
}
