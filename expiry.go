package agent

import (
	"errors"
	"time"
)

// MaxIngressTTL is the IC's ingress lifetime (ic_limits::MAX_INGRESS_TTL): no
// ingress expiry may lie further than this past a replica's time, and a subnet
// deletes a completed call's request status this long after the call
// completed. Until then it keeps the status, at least as "done".
const MaxIngressTTL = 5 * time.Minute

// statusClockMargin allows for clock skew between the signer and the subnet
// when deciding from a certificate's time how long ago a call was signed.
const statusClockMargin = time.Minute

// ErrExpired reports a call that never entered the IC and never will: its
// request status was absent from a certificate whose time is past the call's
// ingress expiry, taken less than MaxIngressTTL after the call was signed. A
// call unknown to the IC past its expiry stays unknown (interface spec, "Overview
// of canister calling"), and an inducted call's status lives on for
// MaxIngressTTL after it completes, so the call had no effect. Unlike a
// polling timeout, it is proof.
var ErrExpired = errors.New("ingress expired before the call entered the IC")

// neverInducted reports whether a call signed at signedAt with the given
// ingress expiry (Unix nanoseconds), absent from a certificate taken at `at`,
// never was and never will be inducted (see ErrExpired). An unknown (zero)
// signing time proves nothing.
func neverInducted(at, signedAt time.Time, expiry uint64) bool {
	return !signedAt.IsZero() && at.UnixNano() > int64(expiry) &&
		at.Before(signedAt.Add(MaxIngressTTL-statusClockMargin))
}
