package tunnel

// AuditEvent is emitted by the agent over the control channel and recorded by
// the relay in the audit log. It covers events the relay cannot observe
// directly because SSH is carried as opaque bytes through the tunnel.
type AuditEvent struct {
	Event   string `json:"event"`             // ssh_open | ssh_close | ssh_command | ssh_auth_failed
	User    string `json:"user"`              // platform user resolved from the key ("" if unknown)
	SSHUser string `json:"ssh_user"`          // username presented by the SSH client
	Remote  string `json:"remote,omitempty"`  // client address as seen by the relay
	Session string `json:"session,omitempty"` // correlation id shared by open/close
	Command string `json:"command,omitempty"` // command text for exec sessions
	Detail  string `json:"detail,omitempty"`  // preformatted detail for the audit row
}
