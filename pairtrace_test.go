// Diagnostic build only: not meant for upstream.

package whatsmeow

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	waBinary "go.mau.fi/whatsmeow/binary"
	"go.mau.fi/whatsmeow/types"
)

func TestRedactPairTraceNodeHidesSecrets(t *testing.T) {
	const phone = "35799123456"
	const qrRef = "2@AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCdEfGh=="
	const bizName = "Secret Business Name"
	const pushName = "Alice"
	secretBlobs := [][]byte{
		[]byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
		[]byte("noise-public-key-32-bytes-long!!"),
		[]byte("pairing-ref-value-xyz"),
		[]byte(`{"challenge":"c2VjcmV0LWNoYWxsZW5nZQ","rpId":"whatsapp.com"}`),
	}
	userJID := types.NewJID(phone, types.DefaultUserServer)
	deviceJID := types.JID{User: phone, Device: 26, Server: types.DefaultUserServer}
	lidJID := types.JID{User: "123456789012345", Device: 26, Server: types.HiddenUserServer}

	nodes := []waBinary.Node{{
		Tag:   "iq",
		Attrs: waBinary.Attrs{"id": "1234.5678-9", "type": "set", "xmlns": "md", "to": types.ServerJID},
		Content: []waBinary.Node{{
			Tag: "link_code_companion_reg",
			Attrs: waBinary.Attrs{
				"jid": userJID, "stage": "companion_hello", "should_show_push_notification": "true",
			},
			Content: []waBinary.Node{
				{Tag: "link_code_pairing_wrapped_companion_ephemeral_pub", Content: secretBlobs[0]},
				{Tag: "companion_server_auth_key_pub", Content: secretBlobs[1]},
				{Tag: "companion_platform_id", Content: "1"},
				{Tag: "companion_platform_display", Content: "Chrome (Linux)"},
				{Tag: "link_code_pairing_nonce", Content: []byte{0}},
			},
		}},
	}, {
		Tag:   "iq",
		Attrs: waBinary.Attrs{"from": types.ServerJID, "type": "set", "id": "42"},
		Content: []waBinary.Node{{Tag: "pair-device", Content: []waBinary.Node{
			{Tag: "ref", Content: []byte(qrRef)},
			{Tag: "ref", Content: []byte(qrRef + "2")},
		}}},
	}, {
		Tag:   "notification",
		Attrs: waBinary.Attrs{"from": types.ServerJID, "type": "link_code_companion_reg", "id": "3728034975", "t": "1779850586"},
		Content: []waBinary.Node{{
			Tag:   "link_code_companion_reg",
			Attrs: waBinary.Attrs{"stage": "refresh_code", "force_manual_refresh": "true", "jid": phone + "@s.whatsapp.net"},
			Content: []waBinary.Node{
				{Tag: "link_code_pairing_ref", Content: secretBlobs[2]},
			},
		}},
	}, {
		Tag:   "notification",
		Attrs: waBinary.Attrs{"from": types.ServerJID, "type": "passkey_prologue_request", "notify": pushName},
		Content: []waBinary.Node{
			{Tag: "passkey_request_options", Content: secretBlobs[3]},
		},
	}, {
		Tag:   "iq",
		Attrs: waBinary.Attrs{"from": types.ServerJID, "type": "set", "id": "43"},
		Content: []waBinary.Node{{Tag: "pair-success", Content: []waBinary.Node{
			{Tag: "biz", Attrs: waBinary.Attrs{"name": bizName}},
			{Tag: "platform", Attrs: waBinary.Attrs{"name": "android"}},
			{Tag: "device", Attrs: waBinary.Attrs{"jid": deviceJID, "lid": lidJID}},
		}}},
	}}

	var out strings.Builder
	for i := range nodes {
		out.WriteString(redactPairTraceNode(&nodes[i]))
		out.WriteByte('\n')
	}
	trace := out.String()
	t.Log(trace)

	forbidden := []string{phone, lidJID.User, qrRef[2:20], bizName, pushName, "c2VjcmV0", "whatsapp.com"}
	for _, blob := range secretBlobs {
		forbidden = append(forbidden, string(blob), hex.EncodeToString(blob), base64.StdEncoding.EncodeToString(blob))
	}
	for _, needle := range forbidden {
		if strings.Contains(trace, needle) {
			t.Errorf("trace leaks %q", needle)
		}
	}
	for _, needle := range []string{
		`stage="companion_hello"`, `stage="refresh_code"`, `force_manual_refresh="true"`,
		`"Chrome (Linux)"`, `name="android"`, `[80 bytes #`, `[json`, `keys: challenge,rpId`,
		`jid=~@s.whatsapp.net`, `jid=~:26@s.whatsapp.net`, `type="passkey_prologue_request"`,
	} {
		if !strings.Contains(trace, needle) {
			t.Errorf("trace is missing %q", needle)
		}
	}
}
