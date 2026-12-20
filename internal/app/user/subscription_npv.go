package user

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var npvSubscriptionUserAgent = regexp.MustCompile(`(?i)^(?:npv(?:[ _-]?tunnel)?|napsternetv)(?:[/\s(]|$)`)

// renderNPVSubscription keeps existing account/host selection and credentials.
// Only the SSH presentation changes: NPV's open direct-SSH share payload, whose
// plaintext URL subscription import/refresh was accepted on Android124.0.37 in
// Vendo's recorded device test. This is not a protected NPVS/NPVT exporter.
func renderNPVSubscription(links []string) (string, error) {
	converted := make([]string, 0, len(links))
	for index, link := range links {
		if !strings.HasPrefix(strings.ToLower(link), "ssh:") {
			converted = append(converted, link)
			continue
		}
		value, ok := npvSSHShareLink(link)
		if !ok {
			// Do not put credential-bearing URLs or parser errors in responses/logs.
			return "", subscriptionLinkConversionError("NPV", index, "ssh", nil)
		}
		converted = append(converted, value)
	}
	if len(converted) == 0 {
		return "", nil
	}
	return strings.Join(converted, "\n") + "\n", nil
}

func npvSSHShareLink(link string) (string, bool) {
	parsed, err := url.Parse(link)
	if err != nil || !strings.EqualFold(parsed.Scheme, "ssh") || parsed.Opaque != "" || parsed.User == nil || parsed.Hostname() == "" || parsed.RawQuery != "" || parsed.ForceQuery || (parsed.Path != "" && parsed.Path != "/") {
		return "", false
	}
	username := parsed.User.Username()
	password, exists := parsed.User.Password()
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || port < 1 || port > 65535 || username == "" || !exists || password == "" || strings.ContainsAny(parsed.Hostname(), " \t\r\n/#?@") {
		return "", false
	}
	label := parsed.Fragment
	if label == "" {
		label = username
	}
	payload := map[string]any{
		"remarks": label, "sshHost": parsed.Hostname(), "sshPort": port,
		"sshUsername": username, "sshPassword": password, "sshConfigType": "SSH-Direct",
		"sni": "", "tlsVersion": "DEFAULT", "httpProxy": "", "authenticateProxy": false,
		"proxyUsername": "", "proxyPassword": "", "payload": "", "dnsTTMode": "UDP",
		"dnsServer": "", "nameserver": "", "publicKey": "",
		// Native direct-profile client defaults, not a claim that UDP is provisioned.
		"udpgwPort": 7300, "udpgwTransparentDNS": true,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", false
	}
	return "npvt-ssh://" + base64.StdEncoding.EncodeToString(body), true
}
