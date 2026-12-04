package relay

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"causeway/internal/tunnel"
)

func mustLog(t *testing.T, st *Store, serverID int64, user, kind, detail string) {
	t.Helper()
	if err := st.Log(serverID, user, kind, detail); err != nil {
		t.Fatalf("log %s: %v", kind, err)
	}
}

// TestListAuditFiltersAndPaging 覆盖全局审计的过滤、倒序与 offset 翻页。
func TestListAuditFiltersAndPaging(t *testing.T) {
	st := newTestStore(t)
	a, err := st.CreateServer("srv-a", "tok-a", 22100)
	if err != nil {
		t.Fatalf("create srv-a: %v", err)
	}
	b, err := st.CreateServer("srv-b", "tok-b", 22101)
	if err != nil {
		t.Fatalf("create srv-b: %v", err)
	}

	mustLog(t, st, a.ID, "alice", "ssh_open", "ssh_user=root remote=1.2.3.4")
	mustLog(t, st, a.ID, "bob", "ssh_command", "ls -la")
	mustLog(t, st, b.ID, "alice", "terminal_session", "opened")
	mustLog(t, st, a.ID, "alice", "ssh_close", "session=abc")
	// 服务器已不存在时仍应返回记录，server_name 为空。
	mustLog(t, st, 9999, "", "proxy", "connect example.com:443")

	all, hasMore, err := st.ListAudit(AuditFilter{Limit: 100})
	if err != nil {
		t.Fatalf("list all: %v", err)
	}
	if len(all) != 5 || hasMore {
		t.Fatalf("all: got %d rows has_more=%v, want 5/false", len(all), hasMore)
	}
	for i := 1; i < len(all); i++ {
		if all[i-1].ID <= all[i].ID {
			t.Fatalf("not ordered by id desc: %d then %d", all[i-1].ID, all[i].ID)
		}
	}
	if all[0].ServerID != 9999 || all[0].ServerName != "" {
		t.Fatalf("newest row = %+v, want orphan with empty server_name", all[0])
	}
	if all[4].ServerName != "srv-a" || all[4].User != "alice" || all[4].Kind != "ssh_open" {
		t.Fatalf("oldest row = %+v", all[4])
	}

	byServer, _, err := st.ListAudit(AuditFilter{ServerID: a.ID, Limit: 100})
	if err != nil {
		t.Fatalf("filter server: %v", err)
	}
	if len(byServer) != 3 {
		t.Fatalf("server filter: got %d rows, want 3", len(byServer))
	}
	for _, r := range byServer {
		if r.ServerID != a.ID || r.ServerName != "srv-a" {
			t.Fatalf("server filter leaked row %+v", r)
		}
	}

	byUser, _, err := st.ListAudit(AuditFilter{User: "alice", Limit: 100})
	if err != nil {
		t.Fatalf("filter user: %v", err)
	}
	if len(byUser) != 3 {
		t.Fatalf("user filter: got %d rows, want 3", len(byUser))
	}

	byKinds, _, err := st.ListAudit(AuditFilter{Kinds: []string{"ssh_open", "ssh_close"}, Limit: 100})
	if err != nil {
		t.Fatalf("filter kinds: %v", err)
	}
	if len(byKinds) != 2 {
		t.Fatalf("kind filter: got %d rows, want 2", len(byKinds))
	}

	byDetail, _, err := st.ListAudit(AuditFilter{Query: "example.com", Limit: 100})
	if err != nil {
		t.Fatalf("filter q detail: %v", err)
	}
	if len(byDetail) != 1 || byDetail[0].Kind != "proxy" {
		t.Fatalf("q detail: %+v", byDetail)
	}

	byName, _, err := st.ListAudit(AuditFilter{Query: "srv-b", Limit: 100})
	if err != nil {
		t.Fatalf("filter q server name: %v", err)
	}
	if len(byName) != 1 || byName[0].ServerName != "srv-b" {
		t.Fatalf("q server name: %+v", byName)
	}

	byUserName, _, err := st.ListAudit(AuditFilter{Query: "bob", Limit: 100})
	if err != nil {
		t.Fatalf("filter q user: %v", err)
	}
	if len(byUserName) != 1 || byUserName[0].User != "bob" {
		t.Fatalf("q user: %+v", byUserName)
	}

	page1, more1, err := st.ListAudit(AuditFilter{Limit: 2})
	if err != nil {
		t.Fatalf("page1: %v", err)
	}
	if len(page1) != 2 || !more1 {
		t.Fatalf("page1: got %d rows has_more=%v, want 2/true", len(page1), more1)
	}
	page2, more2, err := st.ListAudit(AuditFilter{Limit: 2, Offset: 2})
	if err != nil {
		t.Fatalf("page2: %v", err)
	}
	if len(page2) != 2 || !more2 {
		t.Fatalf("page2: got %d rows has_more=%v, want 2/true", len(page2), more2)
	}
	page3, more3, err := st.ListAudit(AuditFilter{Limit: 2, Offset: 4})
	if err != nil {
		t.Fatalf("page3: %v", err)
	}
	if len(page3) != 1 || more3 {
		t.Fatalf("page3: got %d rows has_more=%v, want 1/false", len(page3), more3)
	}
	seen := map[int64]bool{}
	for _, r := range append(append(page1, page2...), page3...) {
		if seen[r.ID] {
			t.Fatalf("duplicate id %d across pages", r.ID)
		}
		seen[r.ID] = true
	}
	if len(seen) != 5 {
		t.Fatalf("paging covered %d ids, want 5", len(seen))
	}
}

// TestAuditAPIPermissionsAndOutput 覆盖 /api/audit 与 /api/audit/export。
func TestAuditAPIPermissionsAndOutput(t *testing.T) {
	a, st := newTestAPI(t)
	rec, err := st.CreateServer("srv-a", "tok-a", 22110)
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	mustLog(t, st, rec.ID, "alice", "ssh_open", "ssh_user=root remote=1.2.3.4")
	mustLog(t, st, rec.ID, "bob", "ssh_command", "echo hi")
	mustLog(t, st, rec.ID, "alice", "ssh_close", "session=abc")
	h := a.Handler()

	member := memberToken(t, st, "frank")
	for _, path := range []string{"/api/audit", "/api/audit/export?format=csv", "/api/audit/export?format=json"} {
		if w := doRequest(h, http.MethodGet, path, member, ""); w.Code != http.StatusForbidden {
			t.Errorf("member GET %s: got %d, want 403", path, w.Code)
		}
	}

	w := doRequest(h, http.MethodGet, "/api/audit?limit=2", testPlatformToken, "")
	if w.Code != http.StatusOK {
		t.Fatalf("admin audit: got %d (body=%s)", w.Code, w.Body.String())
	}
	var listResp struct {
		Logs    []AuditRecord `json:"logs"`
		HasMore bool          `json:"has_more"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode audit: %v", err)
	}
	if len(listResp.Logs) != 2 || !listResp.HasMore {
		t.Fatalf("audit page: got %d rows has_more=%v", len(listResp.Logs), listResp.HasMore)
	}
	if listResp.Logs[0].Kind != "ssh_close" || listResp.Logs[0].ServerName != "srv-a" {
		t.Fatalf("audit newest = %+v", listResp.Logs[0])
	}

	filtered := doRequest(h, http.MethodGet, "/api/audit?user=alice&kind=ssh_open,ssh_close", testPlatformToken, "")
	if filtered.Code != http.StatusOK {
		t.Fatalf("filtered audit: got %d", filtered.Code)
	}
	if err := json.Unmarshal(filtered.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode filtered audit: %v", err)
	}
	if len(listResp.Logs) != 2 {
		t.Fatalf("filtered audit: got %d rows, want 2", len(listResp.Logs))
	}
	for _, r := range listResp.Logs {
		if r.User != "alice" || (r.Kind != "ssh_open" && r.Kind != "ssh_close") {
			t.Fatalf("filtered row leaked: %+v", r)
		}
	}

	q := doRequest(h, http.MethodGet, "/api/audit?q=echo", testPlatformToken, "")
	if q.Code != http.StatusOK {
		t.Fatalf("q audit: got %d", q.Code)
	}
	if err := json.Unmarshal(q.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode q audit: %v", err)
	}
	if len(listResp.Logs) != 1 || listResp.Logs[0].Detail != "echo hi" {
		t.Fatalf("q audit: %+v", listResp.Logs)
	}

	csvResp := doRequest(h, http.MethodGet, "/api/audit/export?format=csv&user=alice", testPlatformToken, "")
	if csvResp.Code != http.StatusOK {
		t.Fatalf("csv export: got %d (body=%s)", csvResp.Code, csvResp.Body.String())
	}
	if ct := csvResp.Header().Get("Content-Type"); !strings.Contains(ct, "text/csv") {
		t.Fatalf("csv content-type = %q", ct)
	}
	cd := csvResp.Header().Get("Content-Disposition")
	if !strings.HasPrefix(cd, `attachment; filename="audit-`) || !strings.HasSuffix(cd, `.csv"`) {
		t.Fatalf("csv content-disposition = %q", cd)
	}
	rows, err := csv.NewReader(strings.NewReader(csvResp.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("csv rows = %d, want 3 (header + 2)", len(rows))
	}
	wantHeader := []string{"ts", "server_id", "server_name", "user", "kind", "detail"}
	for i := range wantHeader {
		if rows[0][i] != wantHeader[i] {
			t.Fatalf("csv header[%d] = %q, want %q", i, rows[0][i], wantHeader[i])
		}
	}
	for _, row := range rows[1:] {
		if row[3] != "alice" {
			t.Fatalf("csv row user = %q, want alice", row[3])
		}
	}

	jsonResp := doRequest(h, http.MethodGet, "/api/audit/export?format=json", testPlatformToken, "")
	if jsonResp.Code != http.StatusOK {
		t.Fatalf("json export: got %d", jsonResp.Code)
	}
	if ct := jsonResp.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("json content-type = %q", ct)
	}
	if cd := jsonResp.Header().Get("Content-Disposition"); !strings.HasSuffix(cd, `.json"`) {
		t.Fatalf("json content-disposition = %q", cd)
	}
	var exportResp struct {
		Logs []AuditRecord `json:"logs"`
	}
	if err := json.Unmarshal(jsonResp.Body.Bytes(), &exportResp); err != nil {
		t.Fatalf("decode json export: %v", err)
	}
	if len(exportResp.Logs) != 3 {
		t.Fatalf("json export logs = %d, want 3", len(exportResp.Logs))
	}

	if w := doRequest(h, http.MethodGet, "/api/audit/export?format=xml", testPlatformToken, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bad format: got %d, want 400", w.Code)
	}
}

// TestRecordAudit 覆盖 Agent 审计事件的落库、detail 拼装与截断。
func TestRecordAudit(t *testing.T) {
	a, st := newTestAPI(t)
	rec, err := st.CreateServer("srv-a", "tok-a", 22120)
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	reg := a.cfg.Registry

	reg.recordAudit("srv-a", tunnel.AuditEvent{
		Event: "ssh_open", User: "alice", SSHUser: "root", Remote: "1.2.3.4",
	})
	reg.recordAudit("srv-a", tunnel.AuditEvent{
		Event: "ssh_close", User: "alice", Session: "sid-1",
	})
	reg.recordAudit("srv-a", tunnel.AuditEvent{
		Event: "ssh_command", User: "alice", Command: "echo hi", Detail: "custom detail",
	})
	// 空事件丢弃；未知服务器只记日志。
	reg.recordAudit("srv-a", tunnel.AuditEvent{Event: ""})
	reg.recordAudit("missing", tunnel.AuditEvent{Event: "ssh_open"})

	logs, _, err := st.ListAudit(AuditFilter{ServerID: rec.ID, Limit: 100})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(logs) != 3 {
		t.Fatalf("recorded %d rows, want 3", len(logs))
	}
	byKind := map[string]AuditRecord{}
	for _, l := range logs {
		byKind[l.Kind] = l
		if l.User != "alice" || l.ServerName != "srv-a" {
			t.Fatalf("row identity wrong: %+v", l)
		}
	}
	if got := byKind["ssh_open"].Detail; got != "ssh_user=root remote=1.2.3.4" {
		t.Fatalf("ssh_open detail = %q", got)
	}
	if got := byKind["ssh_close"].Detail; got != "session=sid-1" {
		t.Fatalf("ssh_close detail = %q", got)
	}
	if got := byKind["ssh_command"].Detail; got != "custom detail" {
		t.Fatalf("ssh_command detail = %q, want provided detail", got)
	}

	reg.recordAudit("srv-a", tunnel.AuditEvent{
		Event: "ssh_command", User: "alice", Command: strings.Repeat("x", 5000),
	})
	logs, _, err = st.ListAudit(AuditFilter{Kinds: []string{"ssh_command"}, Limit: 100})
	if err != nil {
		t.Fatalf("list truncated: %v", err)
	}
	if len(logs) != 2 {
		t.Fatalf("ssh_command rows = %d, want 2", len(logs))
	}
	if n := len(logs[0].Detail); n != 4096 {
		t.Fatalf("truncated detail len = %d, want 4096", n)
	}
}
