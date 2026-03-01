package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type Config struct {
	AppID        string
	AppSecret    string
	RedirectURL  string // must match exactly what you configured in Meta
	GraphBaseURL string // https://graph.facebook.com
	APIVersion   string // e.g. v21.0 (choose a stable supported version for your app)
	Scopes       []string
	CookieName   string // where we store CSRF state for the browser session
}

func loadConfig() Config {
	return Config{
		AppID:        mustEnv("META_APP_ID"),
		AppSecret:    mustEnv("META_APP_SECRET"),
		RedirectURL:  mustEnv("META_REDIRECT_URL"), // e.g. https://example.com/connect/meta/callback
		GraphBaseURL: envOr("META_GRAPH_BASE_URL", "https://graph.facebook.com"),
		APIVersion:   envOr("META_API_VERSION", "v21.0"),
		// Ads management scopes (adjust to your needs).
		// NOTE: Some permissions require App Review / Advanced Access.
		Scopes:     splitCSV(envOr("META_SCOPES", "ads_read,ads_management,business_management")),
		CookieName: envOr("META_STATE_COOKIE", "__meta_oauth_state"),
	}
}

func mustEnv(k string) string {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		log.Fatalf("missing env %s", k)
	}
	return v
}

func envOr(k, def string) string {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	return v
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ---- Secure requests (appsecret_proof) ----
// Meta secure requests guide: appsecret_proof is HMAC-SHA256(access_token, app_secret). :contentReference[oaicite:1]{index=1}
func appSecretProof(accessToken, appSecret string) string {
	m := hmac.New(sha256.New, []byte(appSecret))
	m.Write([]byte(accessToken))
	return hex.EncodeToString(m.Sum(nil))
}

// ---- OAuth state helpers ----
func newState() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ---- Graph client ----
type GraphClient struct {
	BaseURL     string
	Version     string
	AppSecret   string
	HTTP        *http.Client
	AccessToken string
}

func (g *GraphClient) do(ctx context.Context, method, path string, params url.Values, out any) error {
	if params == nil {
		params = url.Values{}
	}
	// include token + appsecret_proof on server calls
	params.Set("access_token", g.AccessToken)
	params.Set("appsecret_proof", appSecretProof(g.AccessToken, g.AppSecret))

	full := fmt.Sprintf("%s/%s/%s", g.BaseURL, g.Version, strings.TrimPrefix(path, "/"))

	var req *http.Request
	var err error

	if method == http.MethodGet {
		full = full + "?" + params.Encode()
		req, err = http.NewRequestWithContext(ctx, method, full, nil)
	} else {
		req, err = http.NewRequestWithContext(ctx, method, full, strings.NewReader(params.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if err != nil {
		return err
	}

	resp, err := g.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return fmt.Errorf("graph http %d: %s", resp.StatusCode, string(body))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(body, out)
}

// ---- Token responses ----
type tokenResp struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

type debugTokenResp struct {
	Data struct {
		AppID       string   `json:"app_id"`
		Type        string   `json:"type"`
		Application string   `json:"application"`
		ExpiresAt   int64    `json:"expires_at"`
		IsValid     bool     `json:"is_valid"`
		Scopes      []string `json:"scopes"`
		UserID      string   `json:"user_id"`
	} `json:"data"`
}

// ---- Ad accounts ----
type adAccountsResp struct {
	Data []struct {
		ID   string `json:"id"`   // act_123...
		Name string `json:"name"` // may be empty depending on fields
	} `json:"data"`
}

// ---- Handlers ----
func connectMetaStart(cfg Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		state, err := newState()
		if err != nil {
			http.Error(w, "failed to create state", http.StatusInternalServerError)
			return
		}

		// Store CSRF state in an HttpOnly cookie.
		http.SetCookie(w, &http.Cookie{
			Name:     cfg.CookieName,
			Value:    state,
			Path:     "/",
			HttpOnly: true,
			Secure:   true, // require HTTPS in production
			SameSite: http.SameSiteLaxMode,
			MaxAge:   10 * 60,
		})

		u := url.URL{
			Scheme: "https",
			Host:   "www.facebook.com",
			Path:   fmt.Sprintf("/%s/dialog/oauth", cfg.APIVersion),
		}
		q := u.Query()
		q.Set("client_id", cfg.AppID)
		q.Set("redirect_uri", cfg.RedirectURL)
		q.Set("state", state)
		q.Set("response_type", "code")
		q.Set("scope", strings.Join(cfg.Scopes, ","))
		// Optional (recommended): re-prompt if user previously declined some permissions
		// q.Set("auth_type", "rerequest")
		u.RawQuery = q.Encode()

		http.Redirect(w, r, u.String(), http.StatusFound)
	}
}

func connectMetaCallback(cfg Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()

		// 1) Validate state (CSRF)
		stateQ := r.URL.Query().Get("state")
		code := r.URL.Query().Get("code")
		errStr := r.URL.Query().Get("error")
		errReason := r.URL.Query().Get("error_reason")
		errDesc := r.URL.Query().Get("error_description")

		if errStr != "" {
			http.Error(w, fmt.Sprintf("meta auth error: %s (%s) %s", errStr, errReason, errDesc), http.StatusBadRequest)
			return
		}
		if code == "" || stateQ == "" {
			http.Error(w, "missing code/state", http.StatusBadRequest)
			return
		}

		cState, err := r.Cookie(cfg.CookieName)
		if err != nil || cState.Value == "" || cState.Value != stateQ {
			http.Error(w, "invalid state", http.StatusBadRequest)
			return
		}

		// 2) Exchange code -> short-lived user token
		// Meta Access Token guide: exchange via /oauth/access_token. :contentReference[oaicite:2]{index=2}
		shortTok, shortExp, err := exchangeCodeForToken(ctx, cfg, code)
		if err != nil {
			http.Error(w, "code exchange failed: "+err.Error(), http.StatusBadRequest)
			return
		}

		// 3) Exchange short-lived -> long-lived user token (~60 days)
		// Meta long-lived exchange uses grant_type=fb_exchange_token. :contentReference[oaicite:3]{index=3}
		longTok, longExp, err := exchangeForLongLivedToken(ctx, cfg, shortTok)
		if err != nil {
			http.Error(w, "long-lived exchange failed: "+err.Error(), http.StatusBadRequest)
			return
		}

		// 4) Debug token to verify validity + scopes (requires app access token). :contentReference[oaicite:4]{index=4}
		dbg, err := debugToken(ctx, cfg, longTok)
		if err != nil {
			http.Error(w, "debug_token failed: "+err.Error(), http.StatusBadRequest)
			return
		}
		if !dbg.Data.IsValid {
			http.Error(w, "token is not valid", http.StatusBadRequest)
			return
		}

		// 5) Fetch ad accounts user can access (so they can pick one)
		adAccts, err := listAdAccounts(ctx, cfg, longTok)
		if err != nil {
			http.Error(w, "failed to list ad accounts: "+err.Error(), http.StatusBadRequest)
			return
		}

		// TODO: store encrypted token and metadata in your DB (tenant_id/user_id/business_id etc.)
		// NOTE: do NOT log tokens in production.

		resp := map[string]any{
			"user_id": dbg.Data.UserID,
			"scopes":  dbg.Data.Scopes,
			"tokens": map[string]any{
				"short_lived_expires_in_seconds": shortExp,
				"long_lived_expires_in_seconds":  longExp,
				"long_lived_access_token":        longTok, // in production: return a connection_id instead
			},
			"ad_accounts": adAccts.Data,
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}
}

// ---- Token exchange functions ----

func exchangeCodeForToken(ctx context.Context, cfg Config, code string) (accessToken string, expiresIn int, err error) {
	u := fmt.Sprintf("%s/%s/oauth/access_token", cfg.GraphBaseURL, cfg.APIVersion)

	q := url.Values{}
	q.Set("client_id", cfg.AppID)
	q.Set("client_secret", cfg.AppSecret)
	q.Set("redirect_uri", cfg.RedirectURL) // must match exactly
	q.Set("code", code)

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u+"?"+q.Encode(), nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return "", 0, fmt.Errorf("http %d: %s", resp.StatusCode, string(body))
	}
	var tr tokenResp
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", 0, err
	}
	if tr.AccessToken == "" {
		return "", 0, errors.New("missing access_token in response")
	}
	return tr.AccessToken, tr.ExpiresIn, nil
}

func exchangeForLongLivedToken(ctx context.Context, cfg Config, shortLivedToken string) (accessToken string, expiresIn int, err error) {
	u := fmt.Sprintf("%s/%s/oauth/access_token", cfg.GraphBaseURL, cfg.APIVersion)

	q := url.Values{}
	q.Set("grant_type", "fb_exchange_token")
	q.Set("client_id", cfg.AppID)
	q.Set("client_secret", cfg.AppSecret)
	q.Set("fb_exchange_token", shortLivedToken)

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u+"?"+q.Encode(), nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return "", 0, fmt.Errorf("http %d: %s", resp.StatusCode, string(body))
	}
	var tr tokenResp
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", 0, err
	}
	if tr.AccessToken == "" {
		return "", 0, errors.New("missing access_token in long-lived response")
	}
	return tr.AccessToken, tr.ExpiresIn, nil
}

// Debug token requires an app access token or app dev user token. :contentReference[oaicite:5]{index=5}
// App access token commonly: {app-id}|{app-secret}
func debugToken(ctx context.Context, cfg Config, inputToken string) (*debugTokenResp, error) {
	appAccessToken := cfg.AppID + "|" + cfg.AppSecret

	g := &GraphClient{
		BaseURL:     cfg.GraphBaseURL,
		Version:     cfg.APIVersion,
		AppSecret:   cfg.AppSecret,
		HTTP:        &http.Client{Timeout: 20 * time.Second},
		AccessToken: appAccessToken,
	}
	var out debugTokenResp
	params := url.Values{}
	params.Set("input_token", inputToken)
	// appsecret_proof will be computed from appAccessToken + appSecret
	if err := g.do(ctx, http.MethodGet, "/debug_token", params, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func listAdAccounts(ctx context.Context, cfg Config, userAccessToken string) (*adAccountsResp, error) {
	g := &GraphClient{
		BaseURL:     cfg.GraphBaseURL,
		Version:     cfg.APIVersion,
		AppSecret:   cfg.AppSecret,
		HTTP:        &http.Client{Timeout: 20 * time.Second},
		AccessToken: userAccessToken,
	}
	var out adAccountsResp
	params := url.Values{}
	params.Set("fields", "id,name")
	if err := g.do(ctx, http.MethodGet, "/me/adaccounts", params, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func main() {
	cfg := loadConfig()

	mux := http.NewServeMux()
	mux.HandleFunc("/connect/meta/start", connectMetaStart(cfg))
	mux.HandleFunc("/connect/meta/callback", connectMetaCallback(cfg))
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })

	addr := envOr("ADDR", ":8080")
	log.Println("listening on", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatal(err)
	}
}
