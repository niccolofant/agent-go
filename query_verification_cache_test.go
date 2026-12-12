package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/niccolofant/agent-go/certification"
	"github.com/niccolofant/agent-go/certification/bls"
	"github.com/niccolofant/agent-go/certification/hashtree"
	"github.com/niccolofant/agent-go/principal"
)

// keyCacheNet is the IC as a signed-query agent sees it: subnets whose node
// signs query replies, whose key signs the certificate of the node keys, and
// whose canister ranges the root certifies in a delegation. It records the
// canisters whose read_state was asked for.
type keyCacheNet struct {
	tb      testing.TB
	root    *bls.SecretKey
	rootKey []byte
	// sharded is the layout the delegations certify the ranges under:
	// /canister_ranges/<subnet>/<shard>, or the legacy
	// /subnet/<subnet>/canister_ranges.
	sharded bool
	subnets []*keyCacheSubnet
	// forged: a query of the canister is answered by this subnet's node,
	// whichever subnet hosts it.
	forged map[byte]*keyCacheSubnet

	mu    sync.Mutex
	reads []byte
}

type keyCacheSubnet struct {
	id principal.Principal
	// root: the root subnet signs with the root key and has no delegation;
	// its ranges are in its own tree.
	root    bool
	signer  *bls.SecretKey
	key     []byte
	node    principal.Principal
	nodeKey ed25519.PrivateKey
	// shards of the subnet's canister ranges, each a list of [from, to].
	shards [][][2]byte
	// claims are ranges the subnet's own tree says it hosts, which the root
	// did not delegate to it.
	claims [][2]byte
}

func keyCacheCanister(n byte) principal.Principal {
	return principal.Principal{Raw: []byte{0, 0, 0, 0, 0, 0x10, 0, n, 1, 1}}
}

func newKeyCacheNet(tb testing.TB, sharded bool) *keyCacheNet {
	tb.Helper()
	root, rootKey := callCertificateSigner(tb)
	return &keyCacheNet{tb: tb, root: root, rootKey: rootKey, sharded: sharded}
}

// subnet adds a subnet that hosts the canister ranges of shards.
func (n *keyCacheNet) subnet(root bool, shards ...[][2]byte) *keyCacheSubnet {
	n.tb.Helper()
	seed := byte(len(n.subnets) + 1)
	s := &keyCacheSubnet{
		id:      principal.Principal{Raw: []byte{9, seed}},
		root:    root,
		node:    principal.Principal{Raw: []byte{7, seed}},
		nodeKey: ed25519.NewKeyFromSeed(slices.Repeat([]byte{seed}, ed25519.SeedSize)),
		shards:  shards,
	}
	if root {
		s.id, s.signer, s.key = principal.MustDecode(certification.RootSubnetID), n.root, n.rootKey
	} else {
		s.signer, s.key = callCertificateSigner(n.tb)
	}
	n.subnets = append(n.subnets, s)
	return s
}

func (n *keyCacheNet) agent() *Agent {
	n.tb.Helper()
	a, err := New(Config{ClientConfig: []ClientOption{WithHttpClient(&http.Client{Transport: n})}})
	if err != nil {
		n.tb.Fatal(err)
	}
	a.rootKey = n.rootKey
	return a
}

// query sends one signed query to canister and fails the test unless its
// reply verifies.
func (n *keyCacheNet) query(a *Agent, canister byte) {
	n.tb.Helper()
	if out, err := n.tryQuery(a, canister); err != nil || string(out) != "reply" {
		n.tb.Fatalf("query of canister %d = %q, %v", canister, out, err)
	}
}

func (n *keyCacheNet) tryQuery(a *Agent, canister byte) ([]byte, error) {
	n.tb.Helper()
	query, err := a.CreateRawAPIRequest(RequestTypeQuery, keyCacheCanister(canister), "test", nil)
	if err != nil {
		n.tb.Fatal(err)
	}
	return query.QueryRawContext(context.Background(), false)
}

// asked returns the canisters whose read_state was asked for, in order.
func (n *keyCacheNet) asked() []byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.reads)
}

func (n *keyCacheNet) hostOf(canister principal.Principal) (*keyCacheSubnet, int) {
	for _, s := range n.subnets {
		for i, shard := range s.shards {
			for _, r := range shard {
				if r[0] <= canister.Raw[7] && canister.Raw[7] <= r[1] {
					return s, i
				}
			}
		}
	}
	return nil, 0
}

func (n *keyCacheNet) RoundTrip(r *http.Request) (*http.Response, error) {
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) != 6 {
		return nil, errors.New("unexpected path " + r.URL.Path)
	}
	canister, err := principal.Decode(parts[4])
	if err != nil {
		return nil, err
	}
	s, shard := n.hostOf(canister)
	if s == nil {
		return nil, errors.New("no subnet hosts " + parts[4])
	}
	switch parts[5] {
	case "query":
		// A request's id is the representation-independent hash of its
		// content.
		var envelope struct {
			Content cbor.RawMessage `cbor:"content"`
		}
		if err := cbor.NewDecoder(r.Body).Decode(&envelope); err != nil {
			return nil, err
		}
		id, err := certification.HashAny(envelope.Content)
		if err != nil {
			return nil, err
		}
		if forger := n.forged[canister.Raw[7]]; forger != nil {
			s = forger
		}
		return timingResponse(n.tb, s.reply(n.tb, id)), nil
	case "read_state":
		n.mu.Lock()
		n.reads = append(n.reads, canister.Raw[7])
		n.mu.Unlock()
		return timingResponse(n.tb, map[string]any{"certificate": n.certificate(s, shard)}), nil
	}
	return nil, errors.New("unexpected request " + r.URL.Path)
}

// reply is a query reply signed by the subnet's node.
func (s *keyCacheSubnet) reply(tb testing.TB, id RequestID) map[string]any {
	reply := cbor.RawMessage(preparedMarshal(tb, map[string]any{"arg": []byte("reply")}))
	timestamp := time.Now().UnixNano()
	hash, err := certification.RepresentationIndependentHash([]certification.KeyValuePair{
		{Key: "status", Value: "replied"},
		{Key: "reply", Value: reply},
		{Key: "timestamp", Value: timestamp},
		{Key: "request_id", Value: id[:]},
	})
	if err != nil {
		tb.Fatal(err)
	}
	return map[string]any{
		"status": "replied", "reply": reply,
		"signatures": []any{map[string]any{
			"identity":  s.node.Raw,
			"signature": ed25519.Sign(s.nodeKey, append([]byte("\x0Bic-response"), hash[:]...)),
			"timestamp": uint64(timestamp),
		}},
	}
}

func keyCacheRanges(tb testing.TB, shards ...[][2]byte) hashtree.Leaf {
	var ranges [][]any
	for _, shard := range shards {
		for _, r := range shard {
			ranges = append(ranges, []any{keyCacheCanister(r[0]).Raw, keyCacheCanister(r[1]).Raw})
		}
	}
	return hashtree.Leaf(preparedMarshal(tb, ranges))
}

// certificate is the read_state certificate of the subnet's node keys, as a
// canister of its shard gets it: of the sharded ranges the delegation
// reveals that shard alone, the others pruned.
func (n *keyCacheNet) certificate(s *keyCacheSubnet, shard int) []byte {
	nodeKey, err := x509.MarshalPKIXPublicKey(s.nodeKey.Public())
	if err != nil {
		n.tb.Fatal(err)
	}
	now := hashtree.Leaf(outcomeNat(uint64(time.Now().UnixNano())))
	subnetFields := map[string]hashtree.Node{
		"node": hashtree.Labeled{Label: s.node.Raw, Tree: outcomeFields(map[string]hashtree.Node{"public_key": hashtree.Leaf(nodeKey)})},
	}
	if s.claims != nil {
		subnetFields["canister_ranges"] = keyCacheRanges(n.tb, s.claims)
	}
	if s.root {
		subnetFields["canister_ranges"] = keyCacheRanges(n.tb, s.shards...)
		return outcomeWire(n.tb, s.signer, outcomeFields(map[string]hashtree.Node{
			"subnet": hashtree.Labeled{Label: s.id.Raw, Tree: outcomeFields(subnetFields)}, "time": now,
		}), nil)
	}

	delegated := map[string]hashtree.Node{"public_key": hashtree.Leaf(s.key)}
	rootFields := map[string]hashtree.Node{"time": now}
	if n.sharded {
		var shards hashtree.Node
		for i := range s.shards {
			var node hashtree.Node = hashtree.Labeled{Label: keyCacheCanister(s.shards[i][0][0]).Raw, Tree: keyCacheRanges(n.tb, s.shards[i])}
			if i != shard {
				node = hashtree.Pruned(node.Reconstruct())
			}
			if shards == nil {
				shards = node
			} else {
				shards = hashtree.Fork{LeftTree: shards, RightTree: node}
			}
		}
		rootFields["canister_ranges"] = hashtree.Labeled{Label: s.id.Raw, Tree: shards}
	} else {
		delegated["canister_ranges"] = keyCacheRanges(n.tb, s.shards...)
	}
	rootFields["subnet"] = hashtree.Labeled{Label: s.id.Raw, Tree: outcomeFields(delegated)}
	delegation := map[string]any{"subnet_id": s.id.Raw, "certificate": outcomeWire(n.tb, n.root, outcomeFields(rootFields), nil)}
	return outcomeWire(n.tb, s.signer, outcomeFields(map[string]hashtree.Node{
		"subnet": hashtree.Labeled{Label: s.id.Raw, Tree: outcomeFields(subnetFields)}, "time": now,
	}), delegation)
}

// The keys fetched for one canister serve every canister of the ranges its
// subnet's delegation certifies, under either layout of the ranges. Read
// only under the legacy layout, the ranges of an /api/v3 certificate were
// never found, and the first verified query of every canister fetched the
// keys of its subnet again: 854 read_state requests for 894 first reads
// (12-12, 284 canisters on a handful of subnets).
func TestQueryKeysServeTheCanistersOfTheirSubnetsRanges(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sharded bool
	}{{"sharded ranges", true}, {"legacy ranges", false}} {
		t.Run(tc.name, func(t *testing.T) {
			net := newKeyCacheNet(t, tc.sharded)
			net.subnet(false, [][2]byte{{10, 19}, {40, 49}})
			net.subnet(false, [][2]byte{{20, 29}})
			a := net.agent()

			net.query(a, 12)
			if got := net.asked(); !slices.Equal(got, []byte{12}) {
				t.Fatalf("read_state asked for %v, want the first canister's alone", got)
			}
			for _, canister := range []byte{15, 45, 12, 10, 49} {
				net.query(a, canister)
			}
			if got := net.asked(); !slices.Equal(got, []byte{12}) {
				t.Fatalf("read_state asked for %v: the keys of canister 12's subnet did not serve the canisters of its ranges", got)
			}

			// Another subnet's canisters are served by that subnet's keys.
			net.query(a, 25)
			net.query(a, 21)
			net.query(a, 44)
			if got := net.asked(); !slices.Equal(got, []byte{12, 25}) {
				t.Fatalf("read_state asked for %v, want one fetch a subnet: 12 and 25", got)
			}
		})
	}
}

// A certificate reveals the shard of the ranges that covers its canister,
// the others pruned: a subnet's ranges are learned a shard at a time, and
// one shard does not replace another.
func TestQueryKeysLearnASubnetsRangesAShardAtATime(t *testing.T) {
	net := newKeyCacheNet(t, true)
	net.subnet(false, [][2]byte{{10, 19}}, [][2]byte{{30, 39}})
	a := net.agent()

	net.query(a, 12)
	net.query(a, 15)
	if got := net.asked(); !slices.Equal(got, []byte{12}) {
		t.Fatalf("read_state asked for %v, want canister 12's alone", got)
	}
	// Canister 35 is of the shard not revealed yet.
	net.query(a, 35)
	if got := net.asked(); !slices.Equal(got, []byte{12, 35}) {
		t.Fatalf("read_state asked for %v, want 12 and 35: canister 35's shard was not known", got)
	}
	for _, canister := range []byte{31, 15, 39, 10} {
		net.query(a, canister)
	}
	if got := net.asked(); !slices.Equal(got, []byte{12, 35}) {
		t.Fatalf("read_state asked for %v: a shard learned later replaced the first", got)
	}
}

// The root subnet's certificate has no delegation: its ranges are in its own
// tree.
func TestQueryKeysServeTheRootSubnetsRanges(t *testing.T) {
	net := newKeyCacheNet(t, true)
	net.subnet(true, [][2]byte{{10, 19}})
	a := net.agent()
	for _, canister := range []byte{12, 15, 19} {
		net.query(a, canister)
	}
	if got := net.asked(); !slices.Equal(got, []byte{12}) {
		t.Fatalf("read_state asked for %v, want canister 12's alone", got)
	}
}

// Which canisters a subnet hosts is the root's to say. A subnet whose own
// tree claims ranges the root did not delegate to it does not get its keys
// served for them: a reply to a canister of another subnet, signed by the
// claiming subnet's node, is refused.
func TestQueryKeysOfASubnetDoNotServeRangesItClaimsItself(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sharded bool
	}{{"sharded ranges", true}, {"legacy ranges", false}} {
		t.Run(tc.name, func(t *testing.T) {
			net := newKeyCacheNet(t, tc.sharded)
			claimer := net.subnet(false, [][2]byte{{10, 19}})
			claimer.claims = [][2]byte{{10, 99}}
			net.subnet(false, [][2]byte{{20, 29}})
			net.forged = map[byte]*keyCacheSubnet{25: claimer}
			a := net.agent()

			net.query(a, 12)
			if out, err := net.tryQuery(a, 25); err == nil {
				t.Fatalf("a reply signed by another subnet's node was accepted: %q", out)
			}
			if got := net.asked(); !slices.Equal(got, []byte{12, 25}) {
				t.Fatalf("read_state asked for %v, want 12 and 25: canister 25's keys are its own subnet's to give", got)
			}
			// The host's own reply still verifies.
			net.forged = nil
			net.query(a, 25)
			net.query(a, 15)
		})
	}
}

// A range is the one the cache holds only when both of its ends are: a range
// that grew at either end is another range, and its canisters are served.
func TestQueryKeysTakeARangeWithANewEnd(t *testing.T) {
	for _, tc := range []struct {
		name     string
		grown    [2]byte
		canister byte
	}{{"a later last canister", [2]byte{10, 29}, 25}, {"an earlier first canister", [2]byte{5, 19}, 7}} {
		t.Run(tc.name, func(t *testing.T) {
			net := newKeyCacheNet(t, true)
			s := net.subnet(false, [][2]byte{{10, 19}})
			a := net.agent()
			net.query(a, 12)
			s.shards = [][][2]byte{{tc.grown}}
			if err := a.WarmQueryVerificationCache(keyCacheCanister(12)); err != nil {
				t.Fatal(err)
			}
			net.query(a, tc.canister)
			if got := net.asked(); !slices.Equal(got, []byte{12, 12}) {
				t.Fatalf("read_state asked for %v, want canister 12's twice: the grown range was not taken", got)
			}
		})
	}
}

// Fetching a subnet's keys again adds no range the cache already holds.
func TestQueryKeysKeepARangeOnce(t *testing.T) {
	net := newKeyCacheNet(t, true)
	s := net.subnet(false, [][2]byte{{10, 19}, {40, 49}}, [][2]byte{{60, 69}})
	a := net.agent()
	for range 3 {
		if err := a.WarmQueryVerificationCache(keyCacheCanister(12), keyCacheCanister(65), keyCacheCanister(45)); err != nil {
			t.Fatal(err)
		}
	}
	cache := a.queryVerificationCache
	cache.mu.RLock()
	defer cache.mu.RUnlock()
	if len(cache.ranges) != 1 || len(cache.ranges[0].ranges) != 3 {
		t.Fatalf("cached ranges %v, want the subnet's three, each once", cache.ranges)
	}
	if entry := cache.subnets[principalCacheKey(s.id)]; entry == nil || len(entry.canisterRanges) != 3 {
		t.Fatalf("the subnet's key set holds ranges %v, want its three", entry)
	}
}
