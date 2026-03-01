package meta

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	HTTP        *http.Client
	BaseURL     string // https://graph.facebook.com
	APIVer      string // e.g. v21.0 (choose your target version)
	AppSecret   string
	AccessToken string
}

func NewClient(accessToken, appSecret, apiVer string) *Client {
	return &Client{
		HTTP:        &http.Client{Timeout: 20 * time.Second},
		BaseURL:     "https://graph.facebook.com",
		APIVer:      apiVer,
		AppSecret:   appSecret,
		AccessToken: accessToken,
	}
}

type graphError struct {
	Error struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    int    `json:"code"`
		Subcode int    `json:"error_subcode"`
		FBTrace string `json:"fbtrace_id"`
	} `json:"error"`
}

func (c *Client) Do(ctx context.Context, method, path string, params url.Values, out any) error {
	if params == nil {
		params = url.Values{}
	}
	params.Set("access_token", c.AccessToken)
	params.Set("appsecret_proof", AppSecretProof(c.AccessToken, c.AppSecret))

	fullURL := fmt.Sprintf("%s/%s/%s", c.BaseURL, c.APIVer, strings.TrimPrefix(path, "/"))

	var req *http.Request
	var err error

	if method == http.MethodGet {
		if strings.Contains(fullURL, "?") {
			fullURL += "&" + params.Encode()
		} else {
			fullURL += "?" + params.Encode()
		}
		req, err = http.NewRequestWithContext(ctx, method, fullURL, nil)
	} else {
		body := params.Encode()
		req, err = http.NewRequestWithContext(ctx, method, fullURL, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if err != nil {
		return err
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	b, _ := io.ReadAll(resp.Body)

	if resp.StatusCode >= 400 {
		var ge graphError
		_ = json.Unmarshal(b, &ge)
		return fmt.Errorf("meta graph error (%d): %s (code=%d subcode=%d fbtrace=%s)",
			resp.StatusCode, ge.Error.Message, ge.Error.Code, ge.Error.Subcode, ge.Error.FBTrace)
	}

	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}
