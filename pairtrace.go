// Diagnostic build only: not meant for upstream.
//
// pairtrace logs a redacted outline of every node sent or received while the
// device is not paired yet, at INFO level, so that a new pairing step from the
// server can be seen without enabling the full XML debug log. Byte contents are
// replaced by their length (and a short hash for long values), phone numbers and
// unknown attribute values are hidden, so the trace contains no keys, codes, QR
// data or account data.

package whatsmeow

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	waBinary "go.mau.fi/whatsmeow/binary"
	"go.mau.fi/whatsmeow/types"
)

const pairTraceMaxLen = 6000

// Attributes whose values are short protocol constants and are safe to print as is.
var pairTraceSafeAttrs = []string{
	"id", "t", "type", "stage", "xmlns", "code", "text", "reason", "location", "backoff",
	"force_manual_refresh", "should_show_push_notification", "key-index", "algorithm",
	"version", "class", "count", "offline", "status", "category", "kind", "context",
	"expiration", "mode", "action", "error", "value", "conflict",
}

// Tags whose byte content is a short human-readable protocol value and is safe to print.
var pairTraceSafeTextTags = []string{
	"companion_platform_id", "companion_platform_display",
}

var pairTraceSafeValue = regexp.MustCompile(`^[A-Za-z0-9_.:-]{0,40}$`)
var pairTraceLongNumber = regexp.MustCompile(`[0-9]{5,}`)

func (cli *Client) shouldTracePairing(node *waBinary.Node) bool {
	if node == nil {
		return false
	}
	switch node.Tag {
	case "stream:error", "failure", "xmlstreamend":
		return true
	}
	return !cli.paired.Load()
}

func (cli *Client) tracePairingNode(direction string, node *waBinary.Node) {
	if !cli.shouldTracePairing(node) {
		return
	}
	cli.Log.Infof("[pairtrace] %s %s", direction, redactPairTraceNode(node))
}

func (cli *Client) tracePairingEvent(evt any) {
	if cli.paired.Load() {
		return
	}
	cli.Log.Infof("[pairtrace] event %T", evt)
}

func redactPairTraceNode(node *waBinary.Node) string {
	var sb strings.Builder
	writePairTraceNode(&sb, node, 0)
	out := sb.String()
	if len(out) > pairTraceMaxLen {
		out = out[:pairTraceMaxLen] + "…(truncated)"
	}
	return out
}

func writePairTraceNode(sb *strings.Builder, node *waBinary.Node, depth int) {
	sb.WriteByte('<')
	sb.WriteString(node.Tag)
	keys := make([]string, 0, len(node.Attrs))
	for key := range node.Attrs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		sb.WriteByte(' ')
		sb.WriteString(key)
		sb.WriteByte('=')
		sb.WriteString(redactPairTraceAttr(node.Tag, key, node.Attrs[key]))
	}
	switch content := node.Content.(type) {
	case nil:
		sb.WriteString("/>")
		return
	case []waBinary.Node:
		sb.WriteByte('>')
		if depth >= 8 {
			fmt.Fprintf(sb, "[%d children]", len(content))
		} else {
			for i := range content {
				writePairTraceNode(sb, &content[i], depth+1)
			}
		}
	case []byte:
		sb.WriteByte('>')
		sb.WriteString(redactPairTraceBytes(node.Tag, content))
	case string:
		sb.WriteByte('>')
		sb.WriteString(redactPairTraceBytes(node.Tag, []byte(content)))
	default:
		fmt.Fprintf(sb, ">[%T]", content)
	}
	sb.WriteString("</")
	sb.WriteString(node.Tag)
	sb.WriteByte('>')
}

func redactPairTraceJID(jid types.JID) string {
	if jid.User == "" {
		return jid.String()
	}
	jid.User = "~"
	jid.RawAgent = 0
	return jid.String()
}

func redactPairTraceAttr(tag, key string, value any) string {
	switch typed := value.(type) {
	case types.JID:
		return redactPairTraceJID(typed)
	case string:
		if parsed, err := types.ParseJID(typed); err == nil && strings.Contains(typed, "@") {
			return redactPairTraceJID(parsed)
		}
		safe := slices.Contains(pairTraceSafeAttrs, key) || (key == "name" && tag == "platform")
		if safe && pairTraceSafeValue.MatchString(typed) && (key == "id" || key == "t" || !pairTraceLongNumber.MatchString(typed)) {
			return fmt.Sprintf("%q", typed)
		}
		return fmt.Sprintf("[%d chars]", len(typed))
	case bool, int, int32, int64, uint, uint32, uint64:
		return fmt.Sprintf("%v", typed)
	default:
		return fmt.Sprintf("[%T]", value)
	}
}

func redactPairTraceBytes(tag string, data []byte) string {
	if slices.Contains(pairTraceSafeTextTags, tag) && len(data) <= 64 && pairTracePrintable(data) {
		return fmt.Sprintf("%q", data)
	}
	if len(data) > 0 && (data[0] == '{' || data[0] == '[') {
		var obj map[string]json.RawMessage
		if json.Unmarshal(data, &obj) == nil {
			keys := make([]string, 0, len(obj))
			for key := range obj {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			return fmt.Sprintf("[json %d bytes, keys: %s]", len(data), strings.Join(keys, ","))
		}
	}
	if len(data) >= 16 {
		hash := sha256.Sum256(data)
		return fmt.Sprintf("[%d bytes #%s]", len(data), hex.EncodeToString(hash[:4]))
	}
	return fmt.Sprintf("[%d bytes]", len(data))
}

func pairTracePrintable(data []byte) bool {
	for _, b := range data {
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}
