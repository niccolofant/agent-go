package agent

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"

	"github.com/fxamacker/cbor/v2"
	"github.com/niccolofant/agent-go/certification"
	"github.com/niccolofant/agent-go/certification/hashtree"
	"github.com/niccolofant/agent-go/principal"
	"google.golang.org/protobuf/proto"
)

// ErrReplyPruned reports a certified request status of "done": the call
// reached a terminal state and the subnet has since forgotten its response,
// so waiting cannot recover it. It does not prove the call took effect: a call
// rejected after induction (for instance expired before it started executing)
// is pruned to "done" too. Learn the outcome from the canister instead.
var ErrReplyPruned = errors.New("request status done: response pruned")

// CallAndWait calls a method on a canister and waits for the result.
func (c APIRequest[_, Out]) CallAndWait(out Out) error {
	return c.CallAndWaitWithContext(c.a.ctx, out)
}

// CallAndWaitWithContext is like CallAndWait but uses the given context as the parent
// of the per-request timeouts and the polling loop. Cancellation stops waiting;
// it does not undo an update that the network has already accepted.
func (c APIRequest[_, Out]) CallAndWaitWithContext(ctx context.Context, out Out) error {
	c.a.logger.Printf("[AGENT] CALL %s %s (%x)", c.effectiveCanisterID, c.methodName, c.requestID)
	rawCertificate, err := c.a.call(ctx, c.effectiveCanisterID, c.data)
	if err != nil {
		if !isTransientError(err) {
			return err
		}
		// EOF/transient: fall through to poll to check if it went through
		rawCertificate = nil
	}

	if len(rawCertificate) != 0 {
		var certificate certification.Certificate
		if err := cbor.Unmarshal(rawCertificate, &certificate); err != nil {
			goto poll
		}
		// A v4 synchronous response is served by a single replica. Treat it as
		// authoritative only after the same time, signature, delegation, and
		// canister-range checks used by read_state. If validation fails, the
		// update may still have executed, so resolve it through certified polling
		// instead of returning a potentially false failure.
		if err := certificate.VerifyTime(c.a.certificateMaxAge); err != nil {
			goto poll
		}
		if err := certification.VerifyCertificate(certificate, c.effectiveCanisterID, c.a.rootKey); err != nil {
			goto poll
		}
		path := []hashtree.Label{hashtree.Label("request_status"), c.requestID[:]}
		if raw, err := certificate.Tree.Lookup(append(path, hashtree.Label("reply"))...); err == nil {
			return c.unmarshal(raw, out)
		}
		if status, err := certificate.Tree.Lookup(append(path, hashtree.Label("status"))...); err == nil && string(status) == "done" {
			return ErrReplyPruned
		}

		rejectCode, err := certificate.Tree.Lookup(append(path, hashtree.Label("reject_code"))...)
		if err != nil {
			// Not in tree yet — fall through to poll
			goto poll
		}
		message, _ := certificate.Tree.Lookup(append(path, hashtree.Label("reject_message"))...)
		errorCode, _ := certificate.Tree.Lookup(append(path, hashtree.Label("error_code"))...)
		return preprocessingError{
			RejectCode: uint64FromBytes(rejectCode),
			Message:    string(message),
			ErrorCode:  string(errorCode),
		}
	}

poll:
	raw, err := c.a.poll(ctx, c.effectiveCanisterID, c.requestID, c.ingressExpiry, c.signedAt)
	if err != nil {
		return err
	}
	return c.unmarshal(raw, out)
}

// Call calls a method on a canister and unmarshals the result into the given values.
func (a Agent) Call(canisterID principal.Principal, methodName string, in []any, out []any) error {
	call, err := a.CreateCandidAPIRequest(RequestTypeCall, canisterID, methodName, in...)
	if err != nil {
		return err
	}
	return call.CallAndWait(out)
}

// CallProto calls a method on a canister and unmarshals the result into the given proto message.
func (a Agent) CallProto(canisterID principal.Principal, methodName string, in, out proto.Message) error {
	call, err := a.CreateProtoAPIRequest(RequestTypeCall, canisterID, methodName, in)
	if err != nil {
		return err
	}
	return call.CallAndWait(out)
}

// CallRaw submits an update call with an opaque argument and returns the raw reply bytes.
// Neither the argument nor the reply is interpreted.
//
// Example:
//
//	reply, err := a.CallRaw(canisterID, "ingest", cborBytes)
func (a Agent) CallRaw(canisterID principal.Principal, methodName string, arg []byte) ([]byte, error) {
	call, err := a.CreateRawAPIRequest(RequestTypeCall, canisterID, methodName, arg)
	if err != nil {
		return nil, err
	}
	var out []byte
	if err := call.CallAndWait(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// CallWithContext is like Call but uses the given context as the parent of the
// per-request timeouts and the polling loop. Cancellation stops waiting, not
// execution of an update already accepted by the network.
func (a Agent) CallWithContext(ctx context.Context, canisterID principal.Principal, methodName string, in []any, out []any) error {
	call, err := a.CreateCandidAPIRequest(RequestTypeCall, canisterID, methodName, in...)
	if err != nil {
		return err
	}
	return call.CallAndWaitWithContext(ctx, out)
}

// CallWithEffectiveCanisterID is like Call but lets the caller supply the effective
// canister ID. Needed for management-canister methods whose args carry no canister_id
// (create_canister, provisional_create_canister_with_cycles).
func (a Agent) CallWithEffectiveCanisterID(canisterID, effectiveCanisterID principal.Principal, methodName string, in, out []any) error {
	call, err := a.CreateCandidAPIRequest(RequestTypeCall, canisterID, methodName, in...)
	if err != nil {
		return err
	}
	return call.WithEffectiveCanisterID(effectiveCanisterID).CallAndWait(out)
}

func isTransientError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && (netErr.Timeout() || netErr.Temporary()) {
		return true
	}
	var statusErr *httpStatusError
	if errors.As(err, &statusErr) {
		return statusErr.StatusCode == 408 || statusErr.StatusCode == 429 || statusErr.StatusCode >= 500
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "eof") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "timeout") ||
		strings.Contains(msg, "temporary") ||
		strings.Contains(msg, "tls handshake")
}
