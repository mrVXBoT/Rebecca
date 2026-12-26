package user

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func npvTestPayload(t *testing.T, link string) map[string]any {
	t.Helper()
	if !strings.HasPrefix(link, "npvt-ssh://") {
		t.Fatal("expected NPV SSH carrier")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(link, "npvt-ssh://"))
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func TestNPVSSHSharePreservesAccountAndEndpoint(t *testing.T) {
	for _, host := range []string{"edge.example.com", "[2001:db8::1]"} {
		link := "ssh://alice%40brand:000123@" + host + ":2222#Brand%20%2F%20%D8%AA%D8%B3%D8%AA"
		rendered, ok := npvSSHShareLink(link)
		if !ok {
			t.Fatal("valid direct SSH refused")
		}
		value := npvTestPayload(t, rendered)
		for field, expected := range map[string]any{"sshUsername": "alice@brand", "sshPassword": "000123", "sshHost": strings.Trim(host, "[]"), "sshPort": float64(2222), "remarks": "Brand / تست", "sshConfigType": "SSH-Direct", "udpgwPort": float64(7300), "udpgwTransparentDNS": true} {
			if value[field] != expected {
				t.Errorf("field %s did not preserve its value", field)
			}
		}
	}
	if _, ok := npvSSHShareLink("SSH://alice:000123@edge.example:22"); !ok {
		t.Fatal("case-insensitive SSH scheme refused")
	}
	link, _ := npvSSHShareLink("ssh://alice:p%3Aa%40ss%2F%23%25@edge.example:22")
	if npvTestPayload(t, link)["sshPassword"] != "p:a@ss/#%" {
		t.Fatal("escaped password changed")
	}
}

func TestNPVSSHRejectsUnsupportedOrMalformedWithoutLeakingCredentials(t *testing.T) {
	for _, link := range []string{
		"ssh://alice:private-secret@host:2222?security=tls",
		"ssh://alice:private-secret@host:2222/path",
		"ssh://alice:private-secret@host:2222?",
		"ssh://alice:private-secret@host:0", "ssh://alice:private-secret@host:65536",
		"ssh://alice:private-secret@host", "ssh://alice@host:22", "ssh://alice:@host:22",
		"ssh://:private-secret@host:22", "ssh://alice:private-secret@host:not-a-port",
	} {
		if _, ok := npvSSHShareLink(link); ok {
			t.Fatal("unsafe SSH variant accepted")
		}
		body, err := renderNPVSubscription([]string{link})
		if err == nil || body != "" {
			t.Fatal("invalid SSH must fail without a partial response")
		}
		if strings.Contains(err.Error(), "private-secret") || strings.Contains(err.Error(), "ssh://") {
			t.Fatal("error leaked connection data")
		}
	}
}

func TestNPVClientSelectionAndAliasesPreserveExplicitPolicy(t *testing.T) {
	for _, alias := range []string{"npv", "NPV", "npv_tunnel", "npvtunnel", "npvt", "napsternetv"} {
		normalized, ok := NormalizeSubscriptionClientType(alias)
		if !ok || normalized != "npv" {
			t.Errorf("NPV alias %q not recognized", alias)
		}
	}
	for _, ua := range []string{"Npv Tunnel/124.0.37", "NpvTunnel/124.0.37", "NapsternetV/124", "NPV/57"} {
		if selectSubscriptionClientType(ua, SubscriptionSettings{}) != "npv" {
			t.Errorf("identified NPV not selected")
		}
	}
	for _, ua := range []string{"Dart/3.5", "CFNetwork/1", "Mozilla/5.0", "Happ/1.63.1", "npvicious/1"} {
		if selectSubscriptionClientType(ua, SubscriptionSettings{}) != "v2ray" {
			t.Errorf("unrelated or ambiguous client changed")
		}
	}
	settings := SubscriptionSettings{ClientRoutingRules: []ClientRoutingRule{{Pattern: ".*", Result: "blocked"}}}
	if selectSubscriptionClientType("Npv Tunnel/124", settings) != "blocked" {
		t.Fatal("NPV fallback bypassed admin policy")
	}
}

func newNPVSubscriptionService(t *testing.T) (Service, string) {
	t.Helper()
	service, key := newSubscriptionClientTestService(t)
	var source string
	if err := service.repo.db.QueryRow(`SELECT data FROM xray_config WHERE id=1`).Scan(&source); err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal([]byte(source), &config); err != nil {
		t.Fatal(err)
	}
	config["inbounds"] = append(config["inbounds"].([]any), map[string]any{"tag": "ssh-main", "protocol": "ssh", "port": 2222, "settings": map[string]any{"clients": []any{}}, "streamSettings": map[string]any{"network": "tcp", "security": "none"}})
	raw, _ := json.Marshal(config)
	if _, err := service.repo.db.Exec(`UPDATE xray_config SET data=? WHERE id=1`, string(raw)); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO user_credentials (id,user_id,type,settings) VALUES (10,1,'ssh','{"password":"000123"}')`,
		`INSERT INTO hosts (id,inbound_tag,remark,address,port) VALUES (7,'ssh-main','Brand SSH','ssh.example.com',2222),(8,'ssh-main','Second SSH','ssh2.example.com',2200)`,
		`INSERT INTO service_hosts (service_id,host_id,sort) VALUES (1,7,6),(1,8,7)`,
		`INSERT INTO users (id,username,credential_key,status,used_traffic,service_id,admin_id) VALUES (2,'bob','fedcba9876543210fedcba9876543210','active',0,1,1)`,
		`INSERT INTO user_credentials (id,user_id,type,settings) VALUES (11,2,'ssh','{"password":"654321"}')`,
	} {
		if _, err := service.repo.db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	return service, key
}

func TestNPVSubscriptionUsesScopedNativeCredentialsAndRefresh(t *testing.T) {
	service, key := newNPVSubscriptionService(t)
	ctx := context.Background()
	response, err := service.RenderSubscription(ctx, SubscriptionRenderRequest{Identifier: key, ClientType: "npv", ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if response.MediaType != "text/plain; charset=utf-8" {
		t.Fatal("wrong carrier media")
	}
	var sshProfiles int
	for _, line := range strings.Split(strings.TrimSpace(string(response.Body)), "\n") {
		if !strings.HasPrefix(line, "npvt-ssh://") {
			continue
		}
		value := npvTestPayload(t, line)
		sshProfiles++
		if value["sshUsername"] != "alice" || value["sshPassword"] != "000123" {
			t.Fatal("subscription used another account")
		}
	}
	if sshProfiles != 2 || !strings.Contains(string(response.Body), "vless://") {
		t.Fatal("mixed subscription lost its scoped SSH hosts or VPN links")
	}
	if _, err := service.repo.db.Exec(`UPDATE hosts SET address='new.example.com',port=2223 WHERE id=8`); err != nil {
		t.Fatal(err)
	}
	refreshed, err := service.RenderSubscription(ctx, SubscriptionRenderRequest{Identifier: key, ClientType: "npv", ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if string(response.Body) == string(refreshed.Body) {
		t.Fatal("refresh kept stale endpoint")
	}
	found := false
	for _, line := range strings.Split(strings.TrimSpace(string(refreshed.Body)), "\n") {
		if strings.HasPrefix(line, "npvt-ssh://") {
			p := npvTestPayload(t, line)
			if p["sshHost"] == "new.example.com" && p["sshPort"] == float64(2223) {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("new native host not reflected")
	}
	if _, err := service.RenderSubscription(ctx, SubscriptionRenderRequest{Username: "bob", Key: key, ClientType: "npv", ReadOnly: true}); err == nil {
		t.Fatal("wrong account accepted")
	}
	bob, err := service.RenderSubscription(ctx, SubscriptionRenderRequest{Identifier: "fedcba9876543210fedcba9876543210", ClientType: "npv", ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(bob.Body)), "\n") {
		if strings.HasPrefix(line, "npvt-ssh://") {
			p := npvTestPayload(t, line)
			if p["sshUsername"] != "bob" || p["sshPassword"] != "654321" {
				t.Fatal("second account received first account credentials")
			}
		}
	}
	generic, err := service.RenderSubscription(ctx, SubscriptionRenderRequest{Identifier: key, ClientType: "v2ray", ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(generic.Body))
	if err != nil || !strings.Contains(string(decoded), "ssh://") || strings.Contains(string(decoded), "npvt-ssh://") {
		t.Fatal("existing generic output changed")
	}
	auto, err := service.RenderSubscription(ctx, SubscriptionRenderRequest{Identifier: key, UserAgent: "Npv Tunnel/124.0.37", ReadOnly: true})
	if err != nil || !strings.Contains(string(auto.Body), "npvt-ssh://") {
		t.Fatal("identified client did not receive NPV carrier")
	}
}

func TestNPVSubscriptionRoutesAndInactivePlaceholder(t *testing.T) {
	service, key := newNPVSubscriptionService(t)
	for _, path := range []string{"/sub/" + key + "/npv", "/sub/alice/" + key + "/npv"} {
		request, ok := resolvePrefixedSubscriptionPath(path, "/sub/")
		if !ok || request.ClientType != "npv" {
			t.Fatal("NPV format suffix was not resolved")
		}
		request.ReadOnly = true
		if _, err := service.RenderSubscription(context.Background(), request); err != nil {
			t.Fatal("NPV alias failed native subscription authorization")
		}
	}
	if _, err := service.repo.db.Exec(`UPDATE hosts SET is_disabled=1 WHERE id=8`); err != nil {
		t.Fatal(err)
	}
	response, err := service.RenderSubscription(context.Background(), SubscriptionRenderRequest{Identifier: key, ClientType: "npv", ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(response.Body), "npvt-ssh://") != 1 {
		t.Fatal("disabled host leaked into NPV subscription")
	}
	for _, status := range []string{"disabled", "expired", "limited"} {
		if _, err := service.repo.db.Exec(`UPDATE subscription_settings SET subscription_placeholder_enabled=1`); err != nil {
			t.Fatal(err)
		}
		if _, err := service.repo.db.Exec(`UPDATE users SET status=? WHERE id=1`, status); err != nil {
			t.Fatal(err)
		}
		response, err := service.RenderSubscription(context.Background(), SubscriptionRenderRequest{Identifier: key, ClientType: "npv", ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(response.Body), "npvt-ssh://") || strings.Contains(string(response.Body), "ssh.example.com") {
			t.Fatal("inactive placeholder disclosed active account")
		}
	}
	if _, err := service.RenderSubscription(context.Background(), SubscriptionRenderRequest{Identifier: "invalid-key", ClientType: "npv", ReadOnly: true}); err == nil {
		t.Fatal("format suffix bypassed bearer validation")
	}
}

func TestNPVSubscriptionAdvertisedOnlyForScopedSSHAndRedactedPlaceholder(t *testing.T) {
	service, _ := newNPVSubscriptionService(t)
	owner := AdminContext{Username: "owner", Role: "standard"}
	detail, err := service.UserGet(context.Background(), UserGetRequest{UserID: 1, Admin: owner})
	if err != nil {
		t.Fatal(err)
	}
	if detail.NPVSubscriptionURL != strings.TrimRight(detail.KeySubscriptionURL, "/")+"/npv" {
		t.Fatal("NPV URL did not retain the original bearer")
	}
	if _, err := service.UserGet(context.Background(), UserGetRequest{UserID: 1, Admin: AdminContext{Username: "other", Role: "standard"}}); err == nil {
		t.Fatal("new format widened native user authorization")
	}
	redacted := redactPlaceholderUser(detail, "disabled")
	if redacted.NPVSubscriptionURL != "" {
		t.Fatal("inactive placeholder disclosed underlying key URL")
	}
	if _, err := service.repo.db.Exec(`DELETE FROM service_hosts WHERE host_id IN (7,8)`); err != nil {
		t.Fatal(err)
	}
	detail, err = service.UserGet(context.Background(), UserGetRequest{UserID: 1, Admin: owner})
	if err != nil {
		t.Fatal(err)
	}
	if detail.NPVSubscriptionURL != "" {
		t.Fatal("NPV SSH URL advertised without SSH configuration")
	}
}

func TestNPVSubscriptionPreservesLegacySubscriptionWithoutCredentialKey(t *testing.T) {
	service, _ := newNPVSubscriptionService(t)
	if _, err := service.repo.db.Exec(`DELETE FROM service_hosts WHERE service_id=1 AND host_id NOT IN (7,8)`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.repo.db.Exec(`DELETE FROM user_credentials WHERE user_id=1 AND type<>'ssh'`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.repo.db.Exec(`UPDATE users SET credential_key=NULL,subscription_token='fedcba9876543210aabbccddeeff0011' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	detail, err := service.UserGet(context.Background(), UserGetRequest{UserID: 1, Admin: AdminContext{Username: "owner", Role: "standard"}})
	if err != nil {
		t.Fatal(err)
	}
	if detail.KeySubscriptionURL != "" || detail.NPVSubscriptionURL != strings.TrimRight(detail.SubscriptionURL, "/")+"/npv" {
		t.Fatal("legacy subscription was lost or replaced")
	}
	request, ok := resolvePrefixedSubscriptionPath("/sub/fedcba9876543210aabbccddeeff0011/npv", "/sub/")
	if !ok {
		t.Fatal("legacy format URL failed to resolve")
	}
	request.ReadOnly = true
	response, err := service.RenderSubscription(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(response.Body), "npvt-ssh://") != 2 {
		t.Fatal("legacy bearer did not return its SSH hosts")
	}
	var count int
	if err := service.repo.db.QueryRow(`SELECT count(*) FROM users WHERE id=1 AND credential_key IS NULL AND subscription_token='fedcba9876543210aabbccddeeff0011'`).Scan(&count); err != nil || count != 1 {
		t.Fatal("legacy credential was mutated")
	}
}
