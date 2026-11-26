// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package whatsmeow

import (
	"context"
	"errors"
	"testing"

	waBinary "go.mau.fi/whatsmeow/binary"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
	waLog "go.mau.fi/whatsmeow/util/log"
)

const testPairingRef = "2@test-pairing-ref"

func newCodePairTestClient(t *testing.T) (*Client, *[]any) {
	t.Helper()
	cli := &Client{Log: waLog.Noop}
	cli.phoneLinkingCache.Store(&phoneLinkingCache{
		jid:         types.NewJID("1234567890", types.DefaultUserServer),
		linkingCode: "ABCDEFGH",
		pairingRef:  testPairingRef,
	})
	var evts []any
	cli.AddEventHandler(func(evt any) {
		evts = append(evts, evt)
	})
	return cli, &evts
}

func codePairNotification(attrs waBinary.Attrs, children ...waBinary.Node) *waBinary.Node {
	return &waBinary.Node{
		Tag:   "notification",
		Attrs: waBinary.Attrs{"from": types.ServerJID, "type": "link_code_companion_reg"},
		Content: []waBinary.Node{{
			Tag:     "link_code_companion_reg",
			Attrs:   attrs,
			Content: children,
		}},
	}
}

func pairingRefNode(ref string) waBinary.Node {
	return waBinary.Node{Tag: "link_code_pairing_ref", Content: []byte(ref)}
}

func TestHandleCodePairNotificationRefreshCode(t *testing.T) {
	for _, forceManual := range []bool{false, true} {
		cli, evts := newCodePairTestClient(t)
		attrs := waBinary.Attrs{"stage": "refresh_code"}
		if forceManual {
			attrs["force_manual_refresh"] = "true"
		}
		err := cli.handleCodePairNotification(context.Background(), codePairNotification(attrs, pairingRefNode(testPairingRef)))
		if err != nil {
			t.Fatalf("force_manual_refresh=%t: unexpected error: %v", forceManual, err)
		}
		if len(*evts) != 1 {
			t.Fatalf("force_manual_refresh=%t: expected 1 event, got %d", forceManual, len(*evts))
		}
		evt, ok := (*evts)[0].(*events.PairCodeRefresh)
		if !ok {
			t.Fatalf("force_manual_refresh=%t: expected *events.PairCodeRefresh, got %T", forceManual, (*evts)[0])
		}
		if evt.ForceManualRefresh != forceManual {
			t.Errorf("expected ForceManualRefresh=%t, got %t", forceManual, evt.ForceManualRefresh)
		}
		if cli.phoneLinkingCache.Load() != nil {
			t.Errorf("force_manual_refresh=%t: expected the retired code to be forgotten", forceManual)
		}
	}
}

func TestHandleCodePairNotificationRefreshCodeRejected(t *testing.T) {
	t.Run("ref mismatch", func(t *testing.T) {
		cli, evts := newCodePairTestClient(t)
		notif := codePairNotification(waBinary.Attrs{"stage": "refresh_code"}, pairingRefNode("2@another-ref"))
		if err := cli.handleCodePairNotification(context.Background(), notif); err == nil {
			t.Error("expected an error for a refresh of another pairing ref")
		}
		if len(*evts) != 0 {
			t.Errorf("expected no events, got %d", len(*evts))
		}
		if cli.phoneLinkingCache.Load() == nil {
			t.Error("expected the current code to be kept")
		}
	})
	t.Run("no pending pairing", func(t *testing.T) {
		cli, evts := newCodePairTestClient(t)
		cli.phoneLinkingCache.Store(nil)
		notif := codePairNotification(waBinary.Attrs{"stage": "refresh_code"}, pairingRefNode(testPairingRef))
		if err := cli.handleCodePairNotification(context.Background(), notif); err == nil {
			t.Error("expected an error without a pending pairing")
		}
		if len(*evts) != 0 {
			t.Errorf("expected no events, got %d", len(*evts))
		}
	})
}

func TestHandleCodePairNotificationUnknownStage(t *testing.T) {
	cli, evts := newCodePairTestClient(t)
	notif := codePairNotification(waBinary.Attrs{"stage": "some_future_stage"}, pairingRefNode(testPairingRef))
	if err := cli.handleCodePairNotification(context.Background(), notif); err != nil {
		t.Errorf("expected unknown stages to be ignored, got %v", err)
	}
	if len(*evts) != 0 {
		t.Errorf("expected no events, got %d", len(*evts))
	}
	if cli.phoneLinkingCache.Load() == nil {
		t.Error("expected the current code to be kept")
	}
}

func TestHandleCodePairNotificationPrimaryHelloValidation(t *testing.T) {
	for _, attrs := range []waBinary.Attrs{{"stage": "primary_hello"}, {}} {
		cli, _ := newCodePairTestClient(t)
		err := cli.handleCodePairNotification(context.Background(), codePairNotification(attrs, pairingRefNode(testPairingRef)))
		var missingErr *ElementMissingError
		if !errors.As(err, &missingErr) || missingErr.Tag != "link_code_pairing_wrapped_primary_ephemeral_pub" {
			t.Errorf("stage %q: expected missing wrapped primary ephemeral pub error, got %v", attrs["stage"], err)
		}

		cli, _ = newCodePairTestClient(t)
		err = cli.handleCodePairNotification(context.Background(), codePairNotification(attrs,
			pairingRefNode(testPairingRef),
			waBinary.Node{Tag: "link_code_pairing_wrapped_primary_ephemeral_pub", Content: make([]byte, 40)},
		))
		if err == nil || errors.As(err, &missingErr) {
			t.Errorf("stage %q: expected length error, got %v", attrs["stage"], err)
		}
	}
}
