package agent

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/niccolofant/agent-go/certification/hashtree"
)

// CallState is one call's certified request status in a certificate.
type CallState struct {
	// Status is received, processing, replied, rejected or done; absent when
	// the subnet has not seen the call yet (it may still enter); expired when
	// it never entered the IC and never will (see ErrExpired).
	Status CallStatus
	// Reply is the certified reply when Status is replied.
	Reply []byte
}

// Final reports whether the call's outcome can no longer change: it replied,
// was rejected, had its response pruned, or expired without entering the IC.
func (s CallState) Final() bool {
	switch s.Status {
	case CallStatusReplied, CallStatusRejected, CallStatusDone, CallStatusExpired:
		return true
	}
	return false
}

// CallState reads the certified request status of a call exported by this
// agent. A restored call (unknown signing time) is never reported expired.
// One read_state may name only one request ID (interface spec, read_state).
func (a *Agent) CallState(ctx context.Context, call *PreparedCall) (CallState, error) {
	if call == nil || !call.sender.Equal(a.sender) {
		return CallState{}, fmt.Errorf("%w: CallState needs a call signed by this agent's sender", ErrInvalidPreparedCall)
	}
	id := call.id
	path := []hashtree.Label{hashtree.Label("request_status"), id[:]}
	certificate, err := a.readStateCertificate(ctx, call.canister, [][]hashtree.Label{path})
	if err != nil {
		return CallState{}, err
	}
	at, err := certificate.Time()
	if err != nil {
		return CallState{}, err
	}
	raw, err := certificate.Tree.Lookup(hashtree.Label("request_status"), id[:], hashtree.Label("status"))
	var lookup hashtree.LookupError
	switch {
	case errors.As(err, &lookup) && lookup.Type == hashtree.LookupResultAbsent:
		if neverInducted(at, call.signedAt, call.expiry) {
			return CallState{Status: CallStatusExpired}, nil
		}
		return CallState{Status: CallStatusAbsent}, nil
	case err != nil:
		return CallState{}, fmt.Errorf("request status %x: %w", id[:], err)
	}
	switch status := CallStatus(raw); status {
	case CallStatusReceived, CallStatusProcessing, CallStatusRejected, CallStatusDone:
		return CallState{Status: status}, nil
	case CallStatusReplied:
		reply, err := certificate.Tree.Lookup(hashtree.Label("request_status"), id[:], hashtree.Label("reply"))
		if err != nil {
			return CallState{}, fmt.Errorf("request status %x: replied without a reply: %w", id[:], err)
		}
		return CallState{Status: status, Reply: reply}, nil
	default:
		return CallState{}, fmt.Errorf("request status %x: unknown status %q", id[:], raw)
	}
}

// WaitCallStates reads each call's CallState in parallel, every gap until it
// is Final, and returns them in order; ctx's error if it ends first, or the
// first non-transient read error.
func (a *Agent) WaitCallStates(ctx context.Context, calls []*PreparedCall, gap time.Duration) ([]CallState, error) {
	states := make([]CallState, len(calls))
	errs := make([]error, len(calls))
	var wg sync.WaitGroup
	for i, call := range calls {
		wg.Go(func() { states[i], errs[i] = a.waitCallState(ctx, call, gap) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return states, nil
}

func (a *Agent) waitCallState(ctx context.Context, call *PreparedCall, gap time.Duration) (CallState, error) {
	for {
		s, err := a.CallState(ctx, call)
		if err == nil && s.Final() {
			return s, nil
		}
		if err != nil && ctx.Err() == nil && !isTransientError(err) {
			return CallState{}, err
		}
		select {
		case <-ctx.Done():
			return CallState{}, ctx.Err()
		case <-time.After(gap):
		}
	}
}
