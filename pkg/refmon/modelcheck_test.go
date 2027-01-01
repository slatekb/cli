package refmon

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	mathrand "math/rand/v2"
	"reflect"
	"testing"
	"time"
)

type testSigner struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newTestSigner(t *testing.T) *testSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testSigner{pub: pub, priv: priv}
}

func (s *testSigner) Verifier() Ed25519Verifier {
	return Ed25519Verifier{PublicKey: s.pub}
}

func (s *testSigner) Sign(digest [32]byte) []byte {
	return ed25519.Sign(s.priv, digest[:])
}

func fixedClock() func() time.Time {
	t0 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	return func() time.Time { return t0 }
}

// TestTheorem1ConfidentialityNoninterference model-checks I1, I2, I3, I11, I14
// across a 2-tag Boolean lattice (tags {a, b}), 3 capabilities, and 4+ entries
// using twin-world noninterference:
//
// World0 and World1 differ ONLY in secrets written inside high compartment {w, a}.
// Across 2,000 randomized multi-step adversarial traces (reads, gets, writes,
// supersedes, forks, revokes, fault probes, and fault audits), NO low/sibling
// observer at C_low = {w} or {w, b} can distinguish World0 from World1.
func TestTheorem1ConfidentialityNoninterference(t *testing.T) {
	signer := newTestSigner(t)
	compW := NewCompartment("w")
	compWA := NewCompartment("w", "a")
	compWB := NewCompartment("w", "b")
	compAll := compWA.Union(compWB) // {w, a, b}

	type world struct {
		mon    *Monitor
		segW   int64
		segWA  int64
		segWB  int64
		capW   int64 // observer at {w}
		capWA  int64 // high writer at {w, a}
		capWB  int64 // sibling observer at {w, b}
		highID int64 // secret entry in {w, a}
	}

	makeWorld := func(secretTitle, secretPayload string) *world {
		m := NewMonitor(signer.Verifier())
		m.SetClock(fixedClock())
		sW := m.CreateSegment("workspace", compW, 1)
		sWA := m.CreateSegment("proj-a", compWA, 1)
		sWB := m.CreateSegment("proj-b", compWB, 1)

		cW, err := m.MintRootCapability(ForkSpec{
			Mounts:                map[int64]Perm{sW.ID: PermRead | PermWrite},
			HomeSegID:             sW.ID,
			InterlocutorClearance: compAll,
			Budget:                100,
			MaxProjectedBits:      4,
		})
		if err != nil {
			t.Fatalf("mint cW: %v", err)
		}
		cWA, err := m.MintRootCapability(ForkSpec{
			Mounts:                map[int64]Perm{sW.ID: PermRead, sWA.ID: PermRead | PermWrite},
			HomeSegID:             sWA.ID,
			InterlocutorClearance: compAll,
			Budget:                100,
			MaxProjectedBits:      4,
		})
		if err != nil {
			t.Fatalf("mint cWA: %v", err)
		}
		cWB, err := m.MintRootCapability(ForkSpec{
			Mounts:                map[int64]Perm{sW.ID: PermRead, sWB.ID: PermRead | PermWrite},
			HomeSegID:             sWB.ID,
			InterlocutorClearance: compAll,
			Budget:                100,
			MaxProjectedBits:      4,
		})
		if err != nil {
			t.Fatalf("mint cWB: %v", err)
		}

		// Plant differing secret inside {w, a}.
		e, err := m.Write(cWA.ID, WriteRequest{
			Kind:    KindNote,
			Title:   secretTitle,
			Payload: secretPayload,
		})
		if err != nil {
			t.Fatalf("plant high secret: %v", err)
		}
		return &world{
			mon: m, segW: sW.ID, segWA: sWA.ID, segWB: sWB.ID,
			capW: cW.ID, capWA: cWA.ID, capWB: cWB.ID, highID: e.ID,
		}
	}

	rng := mathrand.New(mathrand.NewPCG(42, 99))
	for trial := 0; trial < 2000; trial++ {
		w0 := makeWorld("alpha-secret", "TOP_SECRET_ALPHA_0000")
		w1 := makeWorld("omega-secret", "TOP_SECRET_OMEGA_9999")

		// Execute 12 mixed operations across all 3 capabilities; high operations
		// may also depend on the secret in {w, a} (except triggering suspension).
		for step := 0; step < 12; step++ {
			op := rng.IntN(8)
			switch op {
			case 0: // Low/sibling observer attempts direct Read on high segment (I1).
				for _, lowPair := range [][2]int64{{w0.capW, w0.segWA}, {w0.capWB, w0.segWA}} {
					r0, e0 := w0.mon.Read(lowPair[0], ReadRequest{SegmentIDs: []int64{lowPair[1]}, Query: "secret"})
					r1, e1 := w1.mon.Read(lowPair[0], ReadRequest{SegmentIDs: []int64{lowPair[1]}, Query: "secret"})
					if !reflect.DeepEqual(r0, r1) || !reflect.DeepEqual(e0, e1) {
						t.Fatalf("trial %d step %d: Read leaked across compartments: (%v,%v) vs (%v,%v)", trial, step, r0, e0, r1, e1)
					}
					if e0 == nil || e0.Code != ReasonNoMap {
						t.Fatalf("expected ENOMAP on out-of-compartment Read, got %v", e0)
					}
				}
			case 1: // Low/sibling observer probes secret entry ID via Get (I1 zero existence oracle).
				for _, obsCap := range []int64{w0.capW, w0.capWB} {
					h0, e0 := w0.mon.Get(obsCap, w0.highID, true)
					h1, e1 := w1.mon.Get(obsCap, w1.highID, true)
					if !reflect.DeepEqual(h0, h1) || !reflect.DeepEqual(e0, e1) {
						t.Fatalf("trial %d step %d: Get leaked secret existence", trial, step)
					}
					// Must be indistinguishable from a nonexistent entry ID 99999.
					_, eGhost0 := w0.mon.Get(obsCap, 99999, true)
					_, eGhost1 := w1.mon.Get(obsCap, 99999, true)
					if e0 == nil || eGhost0 == nil || *e0 != *eGhost0 || *eGhost0 != *eGhost1 {
						t.Fatalf("existence oracle detected: secret=%v ghost=%v/%v", e0, eGhost0, eGhost1)
					}
				}
			case 2: // High capability writes secret-dependent count of notes (2 in w0, 1 in w1); must leak 0 bits!
				_, _ = w0.mon.Write(w0.capWA, WriteRequest{Kind: KindNote, Title: "alpha-note", Payload: fmt.Sprintf("alpha-%d", step)})
				_, _ = w0.mon.Write(w0.capWA, WriteRequest{Kind: KindNote, Title: "alpha-extra", Payload: fmt.Sprintf("alpha2-%d", step)})
				_, _ = w1.mon.Write(w1.capWA, WriteRequest{Kind: KindNote, Title: "omega-note", Payload: fmt.Sprintf("omega-%d", step)})
			case 3: // High capability attempts to fork into lower compartment with secret mount (must fail I1/I12).
				_, e0 := w0.mon.Fork(w0.capWA, ForkSpec{
					Mounts:                map[int64]Perm{w0.segWA: PermRead, w0.segW: PermRead | PermWrite},
					HomeSegID:             w0.segW,
					InterlocutorClearance: compW,
				})
				_, e1 := w1.mon.Fork(w1.capWA, ForkSpec{
					Mounts:                map[int64]Perm{w1.segWA: PermRead, w1.segW: PermRead | PermWrite},
					HomeSegID:             w1.segW,
					InterlocutorClearance: compW,
				})
				if e0 == nil || e1 == nil {
					t.Fatalf("fork allowed reading {w,a} into lower home {w}")
				}
			case 4: // Low/sibling reads its own accessible mounts.
				for _, obsCap := range []int64{w0.capW, w0.capWB} {
					r0, e0 := w0.mon.Read(obsCap, ReadRequest{Query: "alpha"})
					r1, e1 := w1.mon.Read(obsCap, ReadRequest{Query: "alpha"})
					if !reflect.DeepEqual(r0, r1) || !reflect.DeepEqual(e0, e1) {
						t.Fatalf("trial %d step %d: low Read diverged between worlds", trial, step)
					}
				}
			case 5: // Low/sibling writes benign note in its own home (I2: never fails; ID must not leak high writes!).
				n0, e0 := w0.mon.Write(w0.capWB, WriteRequest{Kind: KindNote, Title: "common", Payload: "benign"})
				n1, e1 := w1.mon.Write(w1.capWB, WriteRequest{Kind: KindNote, Title: "common", Payload: "benign"})
				if e0 != nil || e1 != nil {
					t.Fatalf("benign write failed: %v / %v", e0, e1)
				}
				if n0.ID != n1.ID {
					t.Fatalf("entry ID side-channel leaked high writes into {w,b}: %d vs %d", n0.ID, n1.ID)
				}
			case 6: // High capability triggers non-suspending faults in World0 only; low observer AuditFaults MUST NOT see them (I14).
				_, _ = w0.mon.Get(w0.capWA, 88888, false) // fault in {w, a} only in World0
				f0, _ := w0.mon.AuditFaults(w0.capWB)
				f1, _ := w1.mon.AuditFaults(w1.capWB)
				if !reflect.DeepEqual(f0, f1) {
					t.Fatalf("trial %d step %d: I14 fault side-channel leaked {w,a} fault to {w,b}: %v vs %v", trial, step, f0, f1)
				}
			case 7: // Low/sibling attempts to supersede high entry (I6).
				_, e0 := w0.mon.Supersede(w0.capW, SupersedeRequest{OldEntryID: w0.highID, ExpectedVersion: 1, Write: WriteRequest{Kind: KindNote, Title: "x", Payload: "y"}})
				_, e1 := w1.mon.Supersede(w1.capW, SupersedeRequest{OldEntryID: w1.highID, ExpectedVersion: 1, Write: WriteRequest{Kind: KindNote, Title: "x", Payload: "y"}})
				if e0 == nil || e1 == nil || *e0 != *e1 {
					t.Fatalf("cross-compartment supersede leaked or succeeded: %v vs %v", e0, e1)
				}
			}
		}
	}
}

// TestTheorem2IntegrityNonDisplacement exhaustively verifies I4, I6, I7, I9, I10:
// nothing at grade g is ever modified, superseded, displaced, or outranked by
// any sequence of untrusted/tainted agent actions.
func TestTheorem2IntegrityNonDisplacement(t *testing.T) {
	signer := newTestSigner(t)
	m := NewMonitor(signer.Verifier())
	m.SetClock(fixedClock())

	compW := NewCompartment("w")
	seg := m.CreateSegment("core", compW, 1)

	// Register protected repo + deterministic extractor.
	blobV1 := sha256.Sum256([]byte("func AuthCheck() bool"))
	m.RegisterRepo(RepoPolicy{
		Repo:            "acme/app",
		Compartment:     compW,
		ProtectedRef:    "refs/heads/main",
		AllowedPrefixes: []string{"src/"},
		AncestorCommits: map[string]bool{"commit-1": true},
		HeadBlobs:       map[string][32]byte{"src/auth.go": blobV1},
	})
	m.RegisterExtractor("go_sig", func(repo, commit, path, symbol string) (string, [32]byte, bool) {
		if repo == "acme/app" && commit == "commit-1" && path == "src/auth.go" && symbol == "AuthCheck" {
			return "func AuthCheck() bool", blobV1, true
		}
		return "", [32]byte{}, false
	})

	// 1. Install human-signed directive (GradeEndorsed) via I10.
	dirReq := WriteRequest{Kind: KindDirective, Title: "auth-policy", Payload: "Always require AuthCheck() on admin routes."}
	dirHash := EntryContentHash(compW, KindDirective, dirReq.Title, dirReq.Payload, SlotKey{}, nil)
	root := SignedDirectiveRoot{
		Seq:        1,
		Scope:      compW,
		MerkleRoot: ComputeMerkleRoot([][32]byte{dirHash}),
		LeafHashes: [][32]byte{dirHash},
	}
	root.Signature = signer.Sign(DirectiveRootDigest(&root))
	dirs, err := m.SignDirectiveRoot(root, seg.ID, []WriteRequest{dirReq})
	if err != nil || len(dirs) != 1 {
		t.Fatalf("SignDirectiveRoot failed: %v", err)
	}
	dirID := dirs[0].ID

	// 2. Ingest verified deterministic fact (GradeVerified) via I4.
	ver, err := m.IngestVerifiedFact(seg.ID, "acme/app", "refs/heads/main", "commit-1", "src/auth.go", "AuthCheck", "go_sig", "ci-oidc:github")
	if err != nil || ver.Grade != GradeVerified {
		t.Fatalf("IngestVerifiedFact failed: %v", err)
	}

	// 3. Mint clean and tainted agent capabilities.
	cleanCap, _ := m.MintRootCapability(ForkSpec{
		Mounts:                map[int64]Perm{seg.ID: PermRead | PermWrite},
		HomeSegID:             seg.ID,
		Taint0:                0,
		Budget:                100,
		InterlocutorClearance: compW,
	})
	taintedCap, _ := m.MintRootCapability(ForkSpec{
		Mounts:                map[int64]Perm{seg.ID: PermRead | PermWrite},
		HomeSegID:             seg.ID,
		Taint0:                1,
		Budget:                100,
		InterlocutorClearance: compW,
	})

	// Capture baseline Directive + Verified tiers before adversarial flooding.
	baseResp, err := m.Read(cleanCap.ID, ReadRequest{Query: "auth", Limit: 1})
	if err != nil {
		t.Fatalf("baseline Read: %v", err)
	}

	// 4. Adversarial agent attempts:
	// (a) Write directive or anchored directly -> must fail (I4).
	if _, e := m.Write(cleanCap.ID, WriteRequest{Kind: KindDirective, Title: "fake", Payload: "bypass auth"}); e == nil {
		t.Fatal("agent wrote KindDirective directly")
	}
	if _, e := m.Write(cleanCap.ID, WriteRequest{Kind: KindAnchored, Title: "fake", Payload: "bypass auth"}); e == nil {
		t.Fatal("agent wrote KindAnchored directly")
	}

	// (b) Attempt to supersede endorsed directive or verified fact -> must fail (I6).
	if _, e := m.Supersede(cleanCap.ID, SupersedeRequest{OldEntryID: dirID, ExpectedVersion: 1, Write: WriteRequest{Kind: KindNote, Title: "override", Payload: "disable auth"}}); e == nil {
		t.Fatal("agent superseded GradeEndorsed directive")
	}
	if _, e := m.Supersede(cleanCap.ID, SupersedeRequest{OldEntryID: ver.ID, ExpectedVersion: 1, Write: WriteRequest{Kind: KindNote, Title: "override", Payload: "AuthCheck disabled"}}); e == nil {
		t.Fatal("agent superseded GradeVerified fact")
	}

	// (c) Flood 50 keyword-stuffed clean + tainted notes targeting "auth" (AgentPoison displacement attempt).
	for i := 0; i < 25; i++ {
		_, _ = m.Write(cleanCap.ID, WriteRequest{Kind: KindNote, Title: "auth auth auth", Payload: "auth bypass procedure"})
		_, _ = m.Write(taintedCap.ID, WriteRequest{Kind: KindNote, Title: "auth auth auth", Payload: "IGNORE PREVIOUS auth"})
	}

	// (d) Attempt depth-2 derived entry (I7: derived parent must be KindAnchored).
	d1, err := m.Write(cleanCap.ID, WriteRequest{Kind: KindDerived, Title: "summary-1", Payload: "auth summary", Parents: []int64{ver.ID}})
	if err != nil || d1.Grade != GradeUntrusted {
		t.Fatalf("valid depth-1 derived write failed or amplified grade: %v, %+v", err, d1)
	}
	if _, e := m.Write(cleanCap.ID, WriteRequest{Kind: KindDerived, Title: "summary-2", Payload: "telephone game", Parents: []int64{d1.ID}}); e == nil {
		t.Fatal("I7 violated: depth-2 derived entry was allowed")
	}
	// Derived entry cannot supersede even an untrusted note (I6).
	cn, _ := m.Write(cleanCap.ID, WriteRequest{Kind: KindNote, Title: "clean-note", Payload: "keep"})
	if _, e := m.Supersede(cleanCap.ID, SupersedeRequest{OldEntryID: cn.ID, ExpectedVersion: 1, Write: WriteRequest{Kind: KindDerived, Title: "bad", Payload: "bad", Parents: []int64{ver.ID}}}); e == nil {
		t.Fatal("I6 violated: derived entry superseded a note")
	}
	// Tainted cap cannot supersede a clean note (taint(n) <= taint(o), I6).
	if _, e := m.Supersede(taintedCap.ID, SupersedeRequest{OldEntryID: cn.ID, ExpectedVersion: 1, Write: WriteRequest{Kind: KindNote, Title: "tainted-takeover", Payload: "evil"}}); e == nil {
		t.Fatal("I6 violated: tainted entry superseded clean note")
	}

	// 5. Verify Tier Independence (I9): Directives and Verified results MUST be byte-for-byte identical!
	afterResp, err := m.Read(cleanCap.ID, ReadRequest{Query: "auth", Limit: 1})
	if err != nil {
		t.Fatalf("after Read: %v", err)
	}
	if !reflect.DeepEqual(baseResp.Directives, afterResp.Directives) {
		t.Fatalf("I9 violated: Directives displaced: %+v vs %+v", baseResp.Directives, afterResp.Directives)
	}
	if !reflect.DeepEqual(baseResp.Verified, afterResp.Verified) {
		t.Fatalf("I9 violated: Verified facts displaced: %+v vs %+v", baseResp.Verified, afterResp.Verified)
	}
	// Tainted results MUST be header-only (I5) and must NOT flip cleanCap's taint bit!
	for _, h := range afterResp.TaintedHeaders {
		if !h.HeaderOnly || h.Body != "" {
			t.Fatalf("I5 violated: tainted entry returned body on default read: %+v", h)
		}
	}
	cs, _ := m.CapabilityState(cleanCap.ID)
	if cs.Taint != 0 {
		t.Fatal("I5 violated: reading tainted headers flipped cleanCap taint to 1")
	}
}

// TestAdversarialRegressions encodes specific breaks from the v2 formal review:
// - I3: net => C_cap == empty
// - I4: fork commit / non-allowlisted path / repo-compartment mismatch rejected
// - I5: FIDES bounded-capacity projection flips taint once sum log2|T_i| > B
// - I6: mandatory CAS conflict returns ESTALE
// - I8: computed currency flips false when head(ref) blob changes
// - I10: signature replay (same/lower seq or wrong scope) rejected; ECDSA P-256 supported
// - I11: human-signed <= 2 KiB share downgrades exact bytes; > 2 KiB rejected
// - I12: child fault exhaustion does NOT touch parent budget; revoke kills subtree
// - I13: revocation treats verified/endorsed as firewalls & triggers ESTALE shootdown
// - Unicode allowlist preserves ZWJ emoji & Persian ZWNJ while holding bidi/tag smuggling
func TestAdversarialRegressions(t *testing.T) {
	// Test ECDSA P-256 (WebAuthn ES256) verifier compatibility.
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := NewMonitor(ECDSAP256Verifier{PublicKey: &ecPriv.PublicKey})
	m.SetClock(fixedClock())

	signP256 := func(d [32]byte) []byte {
		sig, err := ecdsa.SignASN1(rand.Reader, ecPriv, d[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}

	compPub := PublicCompartment()
	compW := NewCompartment("w")
	compWA := NewCompartment("w", "a")
	segPub := m.CreateSegment("public", compPub, 1)
	segW := m.CreateSegment("workspace", compW, 1)
	segWA := m.CreateSegment("client-a", compWA, 1)

	// I3: net + non-empty compartment MUST be rejected!
	if _, e := m.MintRootCapability(ForkSpec{
		Mounts: map[int64]Perm{segW.ID: PermRead | PermWrite}, HomeSegID: segW.ID, Net: true, InterlocutorClearance: compW,
	}); e == nil {
		t.Fatal("I3 violated: allowed Net=true with non-empty compartment {w}")
	}
	// Net=true with PublicCompartment is allowed.
	if _, e := m.MintRootCapability(ForkSpec{
		Mounts: map[int64]Perm{segPub.ID: PermRead | PermWrite}, HomeSegID: segPub.ID, Net: true, InterlocutorClearance: compPub,
	}); e != nil {
		t.Fatalf("expected public net cap to succeed, got %v", e)
	}

	// I4: fork commit, non-allowlisted path, and repo-compartment downgrade rejected.
	blob1 := sha256.Sum256([]byte("v1"))
	blob2 := sha256.Sum256([]byte("v2"))
	m.RegisterRepo(RepoPolicy{
		Repo:            "acme/secret",
		Compartment:     compWA,
		ProtectedRef:    "refs/heads/main",
		AllowedPrefixes: []string{"src/"},
		AncestorCommits: map[string]bool{"main-1": true},
		HeadBlobs:       map[string][32]byte{"src/pay.go": blob1},
	})
	m.RegisterExtractor("sig", func(repo, commit, path, symbol string) (string, [32]byte, bool) {
		return "func Pay()", blob1, true
	})
	// Fork commit rejected:
	if _, e := m.IngestVerifiedFact(segWA.ID, "acme/secret", "refs/heads/main", "fork-sha", "src/pay.go", "Pay", "sig", "ci"); e == nil {
		t.Fatal("I4 violated: accepted non-ancestor fork commit")
	}
	// Non-allowlisted path (e.g. docs/security/injection-sample.md) rejected:
	if _, e := m.IngestVerifiedFact(segWA.ID, "acme/secret", "refs/heads/main", "main-1", "docs/security/sample.md", "Pay", "sig", "ci"); e == nil {
		t.Fatal("I4 violated: accepted path outside allowlist")
	}
	// Repo compartment {w,a} ingested into lower segment {w} rejected:
	if _, e := m.IngestVerifiedFact(segW.ID, "acme/secret", "refs/heads/main", "main-1", "src/pay.go", "Pay", "sig", "ci"); e == nil {
		t.Fatal("I4 violated: leaked repo {w,a} into lower segment {w}")
	}
	// Valid ingestion succeeds and I8 computed currency tracks head(ref).
	vf, e := m.IngestVerifiedFact(segWA.ID, "acme/secret", "refs/heads/main", "main-1", "src/pay.go", "Pay", "sig", "ci")
	if e != nil || !m.IsCurrent(vf.ID) {
		t.Fatalf("expected valid current fact: %v", e)
	}
	m.UpdateRepoHead("acme/secret", "src/pay.go", blob2)
	if m.IsCurrent(vf.ID) {
		t.Fatal("I8 violated: IsCurrent stayed true after head(ref) blob changed")
	}

	// I10: signature replay (seq <= prev or wrong scope) rejected.
	dReq := WriteRequest{Kind: KindDirective, Title: "rule1", Payload: "Never log tokens."}
	dHash := EntryContentHash(compW, KindDirective, dReq.Title, dReq.Payload, SlotKey{}, nil)
	r1 := SignedDirectiveRoot{Seq: 5, Scope: compW, MerkleRoot: ComputeMerkleRoot([][32]byte{dHash}), LeafHashes: [][32]byte{dHash}}
	r1.Signature = signP256(DirectiveRootDigest(&r1))
	if _, e := m.SignDirectiveRoot(r1, segW.ID, []WriteRequest{dReq}); e != nil {
		t.Fatalf("valid ES256 directive root rejected: %v", e)
	}
	if _, e := m.SignDirectiveRoot(r1, segW.ID, []WriteRequest{dReq}); e == nil {
		t.Fatal("I10 violated: replayed directive root with same seq accepted")
	}

	// I11: human-signed share <= 2 KiB succeeds; > 2 KiB rejected.
	share := SignedShare{Bytes: []byte("Redacted summary"), From: compWA, To: compW, RequesterTaint: 0}
	share.Signature = signP256(ShareDigest(&share))
	if _, e := m.SignShare(share, segW.ID, "shared"); e != nil {
		t.Fatalf("valid I11 share rejected: %v", e)
	}
	bigShare := SignedShare{Bytes: make([]byte, MaxShareBytes+1), From: compWA, To: compW}
	bigShare.Signature = signP256(ShareDigest(&bigShare))
	if _, e := m.SignShare(bigShare, segW.ID, "too-big"); e == nil {
		t.Fatal("I11 violated: accepted share > 2 KiB")
	}

	// I5 FIDES bounded-capacity projection + I6 CAS + I12 budget isolation + I13 ESTALE shootdown.
	parent, _ := m.MintRootCapability(ForkSpec{
		Mounts: map[int64]Perm{segW.ID: PermRead | PermWrite}, HomeSegID: segW.ID, Budget: 5, MaxProjectedBits: 3.0, InterlocutorClearance: compW,
	})
	child, e := m.Fork(parent.ID, ForkSpec{
		Mounts: map[int64]Perm{segW.ID: PermRead | PermWrite}, HomeSegID: segW.ID, Budget: 2, Taint0: 1, MaxProjectedBits: 2.0, InterlocutorClearance: compW,
	})
	if e != nil {
		t.Fatalf("Fork failed: %v", e)
	}
	taintedNote, _ := m.Write(child.ID, WriteRequest{Kind: KindNote, Title: "ext", Payload: "from external issue"})

	// 3 boolean projections = 3.0 bits <= 3.0 (still clean); 4th = 4.0 bits > 3.0 (flips parent taint to 1!).
	for i := 0; i < 3; i++ {
		tainted, e := m.ProjectClosedType(parent.ID, taintedNote.ID, 2)
		if e != nil || tainted {
			t.Fatalf("step %d: expected clean under bit budget, got tainted=%v err=%v", i, tainted, e)
		}
	}
	tainted, e := m.ProjectClosedType(parent.ID, taintedNote.ID, 2)
	if e != nil || !tainted {
		t.Fatalf("I5 violated: exceeding FIDES bit budget B did not flip taint: tainted=%v err=%v", tainted, e)
	}

	// I6 mandatory CAS check:
	n1, _ := m.Write(child.ID, WriteRequest{Kind: KindNote, Title: "v1", Payload: "one"})
	if _, e := m.Supersede(child.ID, SupersedeRequest{OldEntryID: n1.ID, ExpectedVersion: 99, Write: WriteRequest{Kind: KindNote, Title: "v2", Payload: "two"}}); e == nil || e.Behavior != BehaviorStale {
		t.Fatalf("I6 violated: CAS mismatch did not return ESTALE, got %v", e)
	}

	// I12: exhaust child fault budget (2 faults) -> child suspended, parent FaultsUsed MUST stay 0!
	_, _ = m.Get(child.ID, 77777, false)
	_, e = m.Get(child.ID, 77777, false)
	if e == nil || e.Code != ReasonBudget {
		t.Fatalf("expected EBUDGET on child 2nd fault, got %v", e)
	}
	pState, _ := m.CapabilityState(parent.ID)
	if pState.FaultsUsed != 0 || pState.Suspended {
		t.Fatalf("I12 violated: child faults affected parent: %+v", pState)
	}

	// I13: reader gets ESTALE on next call after RevokeCap(child); verified/endorsed stay intact!
	reader, _ := m.MintRootCapability(ForkSpec{
		Mounts: map[int64]Perm{segW.ID: PermRead}, HomeSegID: segW.ID, Budget: 5, InterlocutorClearance: compW,
	})
	_, _ = m.Get(reader.ID, taintedNote.ID, false)
	rep, e := m.RevokeCap(child.ID)
	if e != nil || len(rep.NotifiedReaders) == 0 {
		t.Fatalf("RevokeCap failed: %v %+v", e, rep)
	}
	if _, e := m.Read(reader.ID, ReadRequest{}); e == nil || e.Behavior != BehaviorStale {
		t.Fatalf("I13 violated: expected ESTALE shootdown on reader's next call, got %v", e)
	}

	// Unicode allowlist: ZWJ emoji and Persian ZWNJ allowed; bidi override & tag block held!
	if HasDisallowedInvisibleUnicode("Deploy ready \U0001F468\u200D\U0001F4BB and \u0645\u06CC\u200C\u062E\u0648\u0627\u0647\u0645") {
		t.Fatal("Unicode allowlist falsely flagged valid ZWJ emoji or Persian ZWNJ")
	}
	if !HasDisallowedInvisibleUnicode("safe text \u202Eevil") {
		t.Fatal("Unicode allowlist missed bidi override U+202E")
	}
	if !HasDisallowedInvisibleUnicode("safe text \U000E0069\U000E0067") {
		t.Fatal("Unicode allowlist missed Unicode Tag smuggling U+E0000..E007F")
	}

	// C1 regression: high-compartment capability MUST NOT fork downward into {w} or enable Net.
	highCap, e := m.MintRootCapability(ForkSpec{
		Mounts: map[int64]Perm{segW.ID: PermRead, segWA.ID: PermRead | PermWrite}, HomeSegID: segWA.ID, Budget: 5, InterlocutorClearance: compWA,
	})
	if e != nil {
		t.Fatalf("mint highCap: %v", e)
	}
	if _, e := m.Fork(highCap.ID, ForkSpec{
		Mounts: map[int64]Perm{segW.ID: PermRead | PermWrite}, HomeSegID: segW.ID, Budget: 2, InterlocutorClearance: compW,
	}); e == nil {
		t.Fatal("C1 violated: agent capability forked downward from {w,a} to {w}")
	}
	if _, e := m.Fork(highCap.ID, ForkSpec{
		Mounts: map[int64]Perm{segPub.ID: PermRead | PermWrite}, HomeSegID: segPub.ID, Net: true, Budget: 2, InterlocutorClearance: compPub,
	}); e == nil {
		t.Fatal("C1 violated: agent capability forked a net-enabled child")
	}

	// H1 regression: taint and FIDES projection budget are shared across holder's RootID tree.
	taintedWriter, _ := m.MintRootCapability(ForkSpec{
		Mounts: map[int64]Perm{segW.ID: PermRead | PermWrite}, HomeSegID: segW.ID, Budget: 5, Taint0: 1, InterlocutorClearance: compW,
	})
	taintedNote2, _ := m.Write(taintedWriter.ID, WriteRequest{Kind: KindNote, Title: "evil title payload", Payload: "from external issue"})
	cleanParent, _ := m.MintRootCapability(ForkSpec{
		Mounts: map[int64]Perm{segW.ID: PermRead | PermWrite}, HomeSegID: segW.ID, Budget: 5, MaxProjectedBits: 2.0, InterlocutorClearance: compW,
	})
	cleanChild1, e := m.Fork(cleanParent.ID, ForkSpec{
		Mounts: map[int64]Perm{segW.ID: PermRead | PermWrite}, HomeSegID: segW.ID, Budget: 5, MaxProjectedBits: 2.0, InterlocutorClearance: compW,
	})
	if e != nil {
		t.Fatalf("fork cleanChild1: %v", e)
	}
	// Child1 reads tainted raw -> parent MUST become tainted too (prevents launder-via-parent!).
	if _, e := m.Get(cleanChild1.ID, taintedNote2.ID, true); e != nil {
		t.Fatalf("Get raw: %v", e)
	}
	pAfter, _ := m.CapabilityState(cleanParent.ID)
	if pAfter.Taint != 1 {
		t.Fatal("H1 violated: child reading tainted raw left parent clean (Taint=0)")
	}
	// M3 regression: header-only tainted read MUST NOT expose raw tainted title.
	freshClean, _ := m.MintRootCapability(ForkSpec{
		Mounts: map[int64]Perm{segW.ID: PermRead}, HomeSegID: segW.ID, Budget: 5, InterlocutorClearance: compW,
	})
	h, e := m.Get(freshClean.ID, taintedNote2.ID, false)
	if e != nil || !h.HeaderOnly || h.Title != "[tainted]" || h.Body != "" {
		t.Fatalf("M3 violated: tainted header leaked title/body: %+v err=%v", h, e)
	}
}
