package relay

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"time"
	"unicode/utf8"

	"causeway/internal/tunnel"
)

// HandleAgent accepts one agent connection: validates registration, registers
// the mux and relay port, then serves until the connection dies.
func HandleAgent(conn net.Conn, reg *Registry) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	f, err := tunnel.ReadFrame(conn)
	if err != nil {
		log.Printf("agent handshake failed: %v", err)
		return
	}
	if f.Type != tunnel.FrameRegister {
		log.Printf("agent sent unexpected frame type %d", f.Type)
		return
	}
	var r tunnel.RegisterMsg
	if err := json.Unmarshal(f.Payload, &r); err != nil {
		log.Printf("agent register parse error: %v", err)
		return
	}
	if err := reg.ValidateToken(r.ServerID, r.Token); err != nil {
		log.Printf("agent %q rejected: %v", r.ServerID, err)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	rec, err := reg.store.GetServerByName(r.ServerID)
	if err != nil {
		log.Printf("agent %q rejected: %v", r.ServerID, err)
		return
	}

	m := tunnel.NewMux(conn, 2)
	m.SetHeartbeat(15*time.Second, 60*time.Second, false)
	reg.ServePeerStreams(r.ServerID, m)

	// Write the ack before Register starts the relay port listener so a
	// locally accepted connection cannot emit stream_open ahead of it.
	ack, err := tunnel.EncodeControl(tunnel.ControlRegistered, map[string]any{
		"version": tunnel.Version,
		"port":    rec.RelayPort,
		"config":  reg.AgentConfig(rec),
	})
	if err != nil {
		return
	}
	if err := tunnel.WriteFrame(conn, tunnel.Frame{Type: tunnel.FrameControl, Payload: ack}); err != nil {
		log.Printf("agent %q ack failed: %v", r.ServerID, err)
		return
	}

	port, err := reg.Register(r.ServerID, r.Hostname, r.Version, m)
	if err != nil {
		log.Printf("agent %q rejected: %v", r.ServerID, err)
		return
	}
	log.Printf("agent %q online (host=%s version=%s) relay port %d", r.ServerID, r.Hostname, r.Version, port)

	m.SetControlHandler(func(c tunnel.ControlMsg) {
		if c.Type == tunnel.ControlAudit {
			var ev tunnel.AuditEvent
			if err := json.Unmarshal(c.Data, &ev); err != nil {
				log.Printf("audit from agent %q: %v", r.ServerID, err)
				return
			}
			reg.recordAudit(r.ServerID, ev)
			return
		}
		log.Printf("control from agent %q: %s", r.ServerID, c.Type)
	})

	err = m.Serve(context.Background())
	reg.Unregister(r.ServerID, m)
	log.Printf("agent %q offline (%v)", r.ServerID, err)
}

// recordAudit persists one audit event reported by an agent. A malformed or
// empty event is dropped; a failed write only logs so it never breaks the
// agent connection.
func (r *Registry) recordAudit(serverName string, ev tunnel.AuditEvent) {
	kind := ev.Event
	if kind == "" {
		return
	}
	rec, err := r.store.GetServerByName(serverName)
	if err != nil {
		log.Printf("audit from agent %q: %v", serverName, err)
		return
	}
	detail := ev.Detail
	if detail == "" {
		switch kind {
		case "ssh_open", "ssh_auth_failed":
			detail = fmt.Sprintf("ssh_user=%s remote=%s", ev.SSHUser, ev.Remote)
		case "ssh_close":
			detail = fmt.Sprintf("session=%s", ev.Session)
		case "ssh_command":
			detail = ev.Command
		}
	}
	detail = truncateAudit(detail, 4096)
	if err := r.store.Log(rec.ID, ev.User, kind, detail); err != nil {
		log.Printf("audit write failed for agent %q: %v", serverName, err)
	}
}

// truncateAudit caps detail at max bytes without splitting a UTF-8 rune.
func truncateAudit(s string, max int) string {
	if len(s) <= max {
		return s
	}
	end := max
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

// ValidateToken checks a plaintext token against the stored hash.
func (r *Registry) ValidateToken(name, token string) error {
	rec, err := r.store.GetServerByName(name)
	if err != nil {
		return err
	}
	if !rec.AdminEnabled {
		return errDisabled
	}
	if HashToken(token) != rec.TokenHash {
		return errBadToken
	}
	return nil
}
