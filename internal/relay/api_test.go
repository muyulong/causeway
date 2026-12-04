package relay

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testPlatformToken = "platform-token-for-tests"

func newTestAPI(t *testing.T) (*API, *Store) {
	t.Helper()
	st := newTestStore(t)
	reg := NewRegistry(st, 22001, "")
	return NewAPI(APIConfig{
		Store:     st,
		Registry:  reg,
		WebToken:  testPlatformToken,
		RelayAddr: "relay.test:9443",
		WebBase:   "http://relay.test:8080",
	}), st
}

func memberToken(t *testing.T, st *Store, name string) string {
	t.Helper()
	u, err := st.CreateUser(name, "hash", "member")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	tok := "session-" + name
	if err := st.CreateSession(tok, u.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("create session: %v", err)
	}
	return tok
}

func doRequest(h http.Handler, method, path, token string, body string) *httptest.ResponseRecorder {
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestAuthenticate(t *testing.T) {
	a, st := newTestAPI(t)

	if _, role, ok := a.authenticate(testPlatformToken); !ok || role != "admin" {
		t.Fatalf("platform token: ok=%v role=%q", ok, role)
	}
	if _, _, ok := a.authenticate(""); ok {
		t.Fatal("empty token must be rejected")
	}
	if _, _, ok := a.authenticate("bogus"); ok {
		t.Fatal("unknown token must be rejected")
	}

	tok := memberToken(t, st, "carol")
	if name, role, ok := a.authenticate(tok); !ok || name != "carol" || role != "member" {
		t.Fatalf("member session: ok=%v name=%q role=%q", ok, name, role)
	}

	// 禁用用户后 session 立即失效（WP2 行为）。
	u, err := st.GetUserByName("carol")
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if err := st.SetUserEnabled(u.ID, false); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	if _, _, ok := a.authenticate(tok); ok {
		t.Fatal("disabled user's session must be rejected")
	}
}

// TestMemberForbiddenOnAdminRoutes 覆盖 WP1 的权限收口。
func TestMemberForbiddenOnAdminRoutes(t *testing.T) {
	a, st := newTestAPI(t)
	tok := memberToken(t, st, "dave")
	h := a.Handler()

	routes := []struct{ method, path, body string }{
		{http.MethodPost, "/api/servers", `{"name":"srv-x"}`},
		{http.MethodDelete, "/api/servers/1", ""},
		{http.MethodPut, "/api/servers/1", `{"proxy_enabled":true}`},
		{http.MethodPost, "/api/servers/1/reconnect", ""},
		{http.MethodPost, "/api/servers/1/upgrade", ""},
		{http.MethodGet, "/api/servers/1/install", ""},
		{http.MethodGet, "/api/servers/1/users", ""},
	}
	for _, rt := range routes {
		w := doRequest(h, rt.method, rt.path, tok, rt.body)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s %s: got %d, want 403 (body=%s)", rt.method, rt.path, w.Code, w.Body.String())
		}
	}
}

// TestMemberAllowedOnReadRoutes 验证成员仍可查看服务器列表与日志。
func TestMemberAllowedOnReadRoutes(t *testing.T) {
	a, st := newTestAPI(t)
	tok := memberToken(t, st, "erin")
	rec, err := st.CreateServer("srv-read", "token", 22010)
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	h := a.Handler()

	for _, path := range []string{"/api/servers", "/api/servers/" + strconv.FormatInt(rec.ID, 10) + "/logs"} {
		w := doRequest(h, http.MethodGet, path, tok, "")
		if w.Code != http.StatusOK {
			t.Errorf("GET %s: got %d, want 200 (body=%s)", path, w.Code, w.Body.String())
		}
	}
}

// TestPlatformTokenCanUseAdminRoutes 验证平台 token 不被 403 拦截。
func TestPlatformTokenCanUseAdminRoutes(t *testing.T) {
	a, _ := newTestAPI(t)
	h := a.Handler()
	w := doRequest(h, http.MethodPost, "/api/servers", testPlatformToken, `{"name":"srv-new"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create server with platform token: got %d, want 201 (body=%s)", w.Code, w.Body.String())
	}
	var resp struct {
		Server struct {
			Name string `json:"name"`
		} `json:"server"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Server.Name != "srv-new" {
		t.Fatalf("created server name = %q", resp.Server.Name)
	}
}

// TestInstallCommandIsOneLine 验证控制台给出的是一条可直接粘贴的命令。
func TestInstallCommandIsOneLine(t *testing.T) {
	a, _ := newTestAPI(t)
	h := a.Handler()
	w := doRequest(h, http.MethodPost, "/api/servers", testPlatformToken, `{"name":"srv-install"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create server: got %d (%s)", w.Code, w.Body.String())
	}
	var resp struct {
		Install string `json:"install"`
		Token   string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if strings.Contains(resp.Install, "\n") {
		t.Fatalf("install command is multi-line: %q", resp.Install)
	}
	if !strings.HasPrefix(resp.Install, "curl -fsSL '") || !strings.HasSuffix(resp.Install, "| bash") {
		t.Fatalf("unexpected install command: %q", resp.Install)
	}
	wantPath := "/install/srv-install/" + resp.Token
	if !strings.Contains(resp.Install, wantPath) {
		t.Fatalf("install command %q does not contain %q", resp.Install, wantPath)
	}
}

// TestInstallScriptEndpoint 验证安装脚本端点的鉴权与内容。
func TestInstallScriptEndpoint(t *testing.T) {
	a, st := newTestAPI(t)
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	rec, err := st.CreateServer("srv-script", token, 22020)
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	h := a.Handler()

	w := doRequest(h, http.MethodGet, "/install/srv-script/"+token, "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("valid token: got %d (%s)", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, "#!/bin/bash") || !strings.Contains(body, `NAME="srv-script"`) {
		t.Fatalf("installer body missing expected content: %q", body)
	}

	wrong := "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	if w := doRequest(h, http.MethodGet, "/install/srv-script/"+wrong, "", ""); w.Code != http.StatusNotFound {
		t.Fatalf("wrong token: got %d, want 404", w.Code)
	}
	if w := doRequest(h, http.MethodGet, "/install/unknown/"+token, "", ""); w.Code != http.StatusNotFound {
		t.Fatalf("unknown server: got %d, want 404", w.Code)
	}

	if err := st.SetAdminEnabled(rec.ID, false); err != nil {
		t.Fatalf("disable server: %v", err)
	}
	if w := doRequest(h, http.MethodGet, "/install/srv-script/"+token, "", ""); w.Code != http.StatusNotFound {
		t.Fatalf("disabled server: got %d, want 404", w.Code)
	}
}

// TestInvalidUsernameRejected 覆盖用户名 XSS 的入口校验。
func TestInvalidUsernameRejected(t *testing.T) {
	a, _ := newTestAPI(t)
	h := a.Handler()
	for _, name := range []string{`a'b`, `a"b`, `a<b`, "a b", ""} {
		body, _ := json.Marshal(map[string]string{"username": name, "password": "password123"})
		w := doRequest(h, http.MethodPost, "/api/users", testPlatformToken, string(body))
		if w.Code != http.StatusBadRequest {
			t.Errorf("username %q: got %d, want 400", name, w.Code)
		}
	}
}
