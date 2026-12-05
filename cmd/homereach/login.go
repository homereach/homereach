package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"rsc.io/qr"
)

// login gets a pairing link from the hosted service with a device code (RFC 8628 in spirit): the user
// approves the code in the dashboard, signed in, and the link pairs this one tunnel.
func login(ctx context.Context, service string) (string, error) {
	var start struct {
		DeviceCode       string `json:"device_code"`
		UserCode         string `json:"user_code"`
		VerificationURI  string `json:"verification_uri"`
		ExpiresIn        int    `json:"expires_in"`
		Interval         int    `json:"interval"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := post(ctx, service+"/api/login", nil, &start); err != nil {
		return "", fmt.Errorf("login: %w", err)
	}
	if start.Error != "" {
		return "", fmt.Errorf("login: %s %s", start.Error, start.ErrorDescription)
	}
	if start.DeviceCode == "" || start.UserCode == "" {
		return "", errors.New("login: the service sent no code")
	}
	fmt.Printf("To pair this tunnel, open %s and enter  %s\n", start.VerificationURI, start.UserCode)
	// The page, not the code: the service never fills the code in for you, against phishing.
	if isTerminal() {
		if code, err := qr.Encode(start.VerificationURI, qr.L); err == nil {
			fmt.Print("or scan to open it on your phone:\n", qrText(code))
		}
	}
	interval := max(time.Duration(start.Interval)*time.Second, time.Second)
	deadline := time.Now().Add(time.Duration(start.ExpiresIn) * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(interval):
		}
		var res struct {
			PairURL          string `json:"pair_url"`
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		err := post(ctx, service+"/api/login/poll", url.Values{"device_code": {start.DeviceCode}}, &res)
		switch {
		case err != nil:
			return "", fmt.Errorf("login: %w", err)
		case res.PairURL != "":
			fmt.Println("approved")
			return res.PairURL, nil
		case res.Error == "authorization_pending":
		case res.Error == "slow_down":
			interval += 5 * time.Second
		case res.Error == "access_denied":
			return "", fmt.Errorf("login refused: %s", res.ErrorDescription)
		case res.Error == "expired_token":
			return "", errors.New("the code expired: run homereach again for a new one")
		default:
			return "", fmt.Errorf("login: %s %s", res.Error, res.ErrorDescription)
		}
	}
	return "", errors.New("the code expired: run homereach again for a new one")
}

// post sends a form and decodes the JSON answer, error statuses included (OAuth errors come as 400).
func post(ctx context.Context, u string, form url.Values, v any) error {
	req, err := http.NewRequestWithContext(ctx, "POST", u, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	c := &http.Client{Timeout: 15 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		return fmt.Errorf("%s: %s", u, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}
