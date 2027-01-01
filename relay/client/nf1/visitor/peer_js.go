// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build js && wasm

package visitor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall/js"
	"time"

	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1/internal/jsconn"
)

// wsMaxMessage is the largest message written to the relay's WebSocket
// (its frame bound).
const wsMaxMessage = 1 << 20

// browserWS is a new WebSocket to addr's relay as a conn (jsconn),
// crediting the relay what it reads.
func browserWS(ctx context.Context, addr capaddr.Address) (c net.Conn, err error) {
	url := "wss://" + addr.Relay + "/nf1/v1"
	defer func() {
		if r := recover(); r != nil { // the constructor threw (a bad URL, a CSP refusal)
			c, err = nil, fmt.Errorf("nf1: websocket %s: %v", url, r)
		}
	}()
	raw := jsconn.Open(ctx, url, wsMaxMessage)
	return raw, nil
}

// jsPeer is the browser's own RTCPeerConnection.
type jsPeer struct {
	pc      js.Value
	onState js.Func
}

// browserPeer is the browser's RTCPeerConnection with stun as its one ICE
// server (no TURN: the relay's WebSocket is the relayed path).
func browserPeer(stun string, up, lost func()) (p Peer, err error) {
	defer func() {
		if r := recover(); r != nil { // no RTCPeerConnection here, or it threw
			p, err = nil, fmt.Errorf("nf1: RTCPeerConnection: %v", r)
		}
	}()
	servers := []any{}
	if stun != "" {
		servers = append(servers, map[string]any{"urls": "stun:" + stun})
	}
	pc := js.Global().Get("RTCPeerConnection").New(map[string]any{"iceServers": servers})
	jp := &jsPeer{pc: pc}
	jp.onState = js.FuncOf(func(js.Value, []js.Value) any {
		switch pc.Get("connectionState").String() {
		case "connected":
			up()
		case "failed", "closed":
			go lost() // off the browser's callback: lost closes the connection
		}
		return nil
	})
	pc.Set("onconnectionstatechange", jp.onState)
	return jp, nil
}

// Channel is a new data channel as a conn, its handlers set before the
// offer or the open: the agent writes its answer when the channel opens,
// and a message before the page listens would be lost.
func (p *jsPeer) Channel(label string) (c net.Conn, err error) {
	defer func() {
		if r := recover(); r != nil { // the connection is closed
			c, err = nil, fmt.Errorf("nf1: data channel: %v", r)
		}
	}()
	return jsconn.New(p.pc.Call("createDataChannel", label), maxMessage), nil
}

// await waits for promise; a rejection is its error.
func await(promise js.Value) (js.Value, error) {
	type result struct {
		v   js.Value
		err error
	}
	ch := make(chan result, 1)
	then := js.FuncOf(func(_ js.Value, a []js.Value) any {
		var v js.Value
		if len(a) > 0 {
			v = a[0]
		}
		ch <- result{v, nil}
		return nil
	})
	defer then.Release()
	catch := js.FuncOf(func(_ js.Value, a []js.Value) any {
		msg := "rejected"
		if len(a) > 0 {
			msg = js.Global().Get("String").Invoke(a[0]).String()
		}
		ch <- result{js.Undefined(), errors.New(msg)}
		return nil
	})
	defer catch.Release()
	promise.Call("then", then, catch)
	r := <-ch
	return r.v, r.err
}

// Offer sets the connection's offer and returns its SDP with the
// candidates gathered within gather (those so far when it runs out).
func (p *jsPeer) Offer(gather time.Duration) (sdp string, err error) {
	defer func() {
		if r := recover(); r != nil {
			sdp, err = "", fmt.Errorf("nf1: offer: %v", r)
		}
	}()
	offer, err := await(p.pc.Call("createOffer"))
	if err != nil {
		return "", err
	}
	complete := make(chan struct{}, 1)
	on := js.FuncOf(func(js.Value, []js.Value) any {
		if p.pc.Get("iceGatheringState").String() == "complete" {
			select {
			case complete <- struct{}{}:
			default:
			}
		}
		return nil
	})
	defer on.Release()
	p.pc.Set("onicegatheringstatechange", on)
	defer p.pc.Set("onicegatheringstatechange", js.Null())
	if _, err := await(p.pc.Call("setLocalDescription", offer)); err != nil {
		return "", err
	}
	if p.pc.Get("iceGatheringState").String() != "complete" {
		t := time.NewTimer(gather)
		defer t.Stop()
		select {
		case <-complete:
		case <-t.C:
		}
	}
	return p.pc.Get("localDescription").Get("sdp").String(), nil
}

// Accept takes the agent's answer.
func (p *jsPeer) Accept(answer string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("nf1: answer: %v", r)
		}
	}()
	_, err = await(p.pc.Call("setRemoteDescription", map[string]any{"type": "answer", "sdp": answer}))
	return err
}

// ToHost: the selected candidate pair's remote candidate is a host one
// (getStats; a browser that names no selected pair: every nominated one's).
func (p *jsPeer) ToHost() (host bool) {
	defer func() {
		if recover() != nil {
			host = false
		}
	}()
	stats, err := await(p.pc.Call("getStats"))
	if err != nil {
		return false
	}
	var picked, nominated []js.Value
	each := js.FuncOf(func(_ js.Value, a []js.Value) any {
		switch s := a[0]; s.Get("type").String() {
		case "transport":
			if id := s.Get("selectedCandidatePairId"); id.Truthy() {
				if pair := stats.Call("get", id); pair.Truthy() {
					picked = append(picked, pair)
				}
			}
		case "candidate-pair":
			if s.Get("nominated").Truthy() && s.Get("state").String() == "succeeded" {
				nominated = append(nominated, s)
			}
		}
		return nil
	})
	defer each.Release()
	stats.Call("forEach", each)
	if len(picked) == 0 {
		picked = nominated
	}
	for _, pair := range picked {
		remote := stats.Call("get", pair.Get("remoteCandidateId"))
		if !remote.Truthy() || remote.Get("candidateType").String() != "host" {
			return false
		}
	}
	return len(picked) > 0
}

// Close closes the connection and its channels.
func (p *jsPeer) Close() error {
	defer func() { _ = recover() }()
	p.pc.Call("close")
	return nil
}
