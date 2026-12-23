// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package dtlshandshake

import (
	"context"
	"errors"
	"time"

	dtlsconfig "github.com/pion/dtls/v4/internal/config"
	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	"github.com/pion/dtls/v4/pkg/protocol/alert"
)

type fsmStateHandler func(context.Context, Conn) (State, error)

// runHandshakeFSM drives the shared preparing/sending/waiting/finished loop.
func runHandshakeFSM(ctx context.Context, conn Conn, initialState State, closed chan struct{}, establishment *Establishment, trace func(State), prepare, send, wait, finish fsmStateHandler) error {
	state := initialState
	defer close(closed)

	for {
		trace(state)
		if state == StateFinished {
			establishment.mark()
		}

		var err error
		switch state {
		case StatePreparing:
			state, err = prepare(ctx, conn)
		case StateSending:
			state, err = send(ctx, conn)
		case StateWaiting:
			state, err = wait(ctx, conn)
		case StateFinished:
			state, err = finish(ctx, conn)
		default:
			return dtlserrors.ErrInvalidFSMTransition
		}
		if err != nil {
			return err
		}
	}
}

// notifyAlert sends a DTLS alert if present and prefers the original error.
func notifyAlert(ctx context.Context, conn Conn, dtlsAlert *alert.Alert, err error) error {
	if dtlsAlert == nil && err != nil {
		errors.As(err, &dtlsAlert)
	}
	if dtlsAlert == nil {
		return err
	}
	if alertErr := conn.Notify(ctx, dtlsAlert.Level, dtlsAlert.Description); alertErr != nil && err == nil {
		return alertErr
	}

	return err
}

// resetRetransmitInterval restarts the retransmission backoff from the configured interval,
// which base records.
func resetRetransmitInterval(retransmitInterval, base *time.Duration, cfg *dtlsconfig.HandshakeConfig) {
	*base = cfg.RetransmitInterval()
	*retransmitInterval = *base
}

func handleRetransmitTimeout(retransmit bool, retransmitInterval, base *time.Duration, cfg *dtlsconfig.HandshakeConfig) State {
	if *base != cfg.RetransmitInterval() {
		// The interval changed while the flight was pending: back off from the new one.
		resetRetransmitInterval(retransmitInterval, base, cfg)
	}
	if !retransmit {
		return StateWaiting
	}
	backoffRetransmitInterval(retransmitInterval, cfg)

	return StateSending
}

func backoffRetransmitInterval(retransmitInterval *time.Duration, cfg *dtlsconfig.HandshakeConfig) {
	// Clamp before doubling, preserving configured intervals above the normal cap.
	if !cfg.DisableRetransmitBackoff && *retransmitInterval < time.Minute {
		*retransmitInterval = min(*retransmitInterval, 30*time.Second) * 2
	}
}

func handleWaitCancellation(retransmitInterval, base *time.Duration, cfg *dtlsconfig.HandshakeConfig, err error) (State, error) {
	resetRetransmitInterval(retransmitInterval, base, cfg)

	return StateErrored, err
}

func backoffPeerRetransmit(after *time.Time, interval *time.Duration, cfg *dtlsconfig.HandshakeConfig) {
	if *interval == 0 {
		*interval = time.Second
	} else {
		backoffRetransmitInterval(interval, cfg)
	}
	*after = time.Now().Add(*interval)
}
