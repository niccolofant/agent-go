package agent

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/niccolofant/agent-go/principal"
)

// A call the subnet never saw ends at the first certificate past its expiry;
// an earlier certificate, an unknown signing time or one too old to rule out
// pruning keeps it polling.
func TestCallAndWaitReturnsExpiredOnceAbsentPastExpiry(t *testing.T) {
	signer, rootKey := callCertificateSigner(t)
	other := RequestID{9, 9, 9} // the certificates prove our request absent
	for _, tc := range []struct {
		name     string
		signedAt func(now time.Time) time.Time
		want     error
		polls    int32
	}{
		{name: "expired", signedAt: func(now time.Time) time.Time { return now }, want: ErrExpired, polls: 2},
		{name: "unknown signing time", signedAt: func(time.Time) time.Time { return time.Time{} }},
		{name: "signed too long ago", signedAt: func(now time.Time) time.Time { return now.Add(-MaxIngressTTL) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			expiry := now.Add(time.Second)
			var polls atomic.Int32
			a := callTestAgent(t, rootKey, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case hasPathSuffix(r.URL.Path, "/call"):
					w.WriteHeader(http.StatusAccepted)
				case hasPathSuffix(r.URL.Path, "/read_state"):
					at := expiry.Add(-time.Millisecond) // the first poll is still before expiry
					if polls.Add(1) > 1 {
						at = expiry.Add(time.Millisecond)
					}
					writeCBOR(t, w, map[string]any{"certificate": marshalCertificate(t, signedCallCertificate(t, signer, other, nil, at))})
				default:
					http.NotFound(w, r)
				}
			})
			a.timeout = 300 * time.Millisecond
			request := callTestRequest(a, RequestID{3, 1, 4})
			request.ingressExpiry, request.signedAt = uint64(expiry.UnixNano()), tc.signedAt(now)

			err := request.CallAndWaitWithContext(context.Background(), new([]byte))
			if tc.want != nil {
				if !errors.Is(err, tc.want) || polls.Load() != tc.polls {
					t.Fatalf("error %v after %d polls, want %v after %d", err, polls.Load(), tc.want, tc.polls)
				}
				return
			}
			if err == nil || errors.Is(err, ErrExpired) {
				t.Fatalf("error = %v, want the poll budget to run out", err)
			}
		})
	}
}

func TestCallState(t *testing.T) {
	signer, rootKey := callCertificateSigner(t)
	replied := RequestID{1}
	now := time.Now()
	later := now.Add(2 * time.Second) // past every expiry below
	var certifiedAt atomic.Int64
	certifiedAt.Store(now.UnixNano())
	a := callTestAgent(t, rootKey, func(w http.ResponseWriter, r *http.Request) {
		if !hasPathSuffix(r.URL.Path, "/read_state") {
			http.NotFound(w, r)
			return
		}
		at := time.Unix(0, certifiedAt.Load())
		writeCBOR(t, w, map[string]any{"certificate": marshalCertificate(t, signedCallCertificate(t, signer, replied, []byte("ok"), at))})
	})
	call := func(id RequestID, expiry time.Time) *PreparedCall {
		return &PreparedCall{sender: a.sender, canister: principal.AnonymousID, id: id, expiry: uint64(expiry.UnixNano()), signedAt: now}
	}
	calls := []*PreparedCall{
		call(replied, now.Add(time.Second)),
		call(RequestID{2}, now.Add(-time.Millisecond)), // absent past its expiry
		call(RequestID{3}, now.Add(time.Second)),       // absent, may still enter
	}
	want := []CallStatus{CallStatusReplied, CallStatusExpired, CallStatusAbsent}
	for i, c := range calls {
		s, err := a.CallState(context.Background(), c)
		if err != nil || s.Status != want[i] || s.Final() != (i < 2) {
			t.Fatalf("call %d: %+v, %v; want %s", i, s, err, want[i])
		}
		if i == 0 && string(s.Reply) != "ok" {
			t.Fatalf("reply = %q", s.Reply)
		}
	}

	// WaitCallStates holds the absent call until a certificate past its expiry.
	go func() {
		time.Sleep(20 * time.Millisecond)
		certifiedAt.Store(later.UnixNano())
	}()
	states, err := a.WaitCallStates(context.Background(), calls, time.Millisecond)
	if err != nil || states[0].Status != CallStatusReplied || states[1].Status != CallStatusExpired || states[2].Status != CallStatusExpired {
		t.Fatalf("WaitCallStates = %+v, %v", states, err)
	}

	if _, err := a.CallState(context.Background(), &PreparedCall{sender: principal.Principal{Raw: []byte{7}}, canister: principal.AnonymousID}); !errors.Is(err, ErrInvalidPreparedCall) {
		t.Fatalf("foreign sender: error = %v", err)
	}
}
