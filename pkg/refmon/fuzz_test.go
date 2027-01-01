package refmon

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func FuzzUnicodeAllowlist(f *testing.F) {
	f.Add("normal ASCII text")
	f.Add("emoji \U0001F468\u200D\U0001F4BB")
	f.Add("persian \u0645\u06CC\u200C\u062E\u0648\u0627\u0647\u0645")
	f.Add("bidi \u202Eattack")
	f.Add("tags \U000E0041\U000E0042")
	f.Fuzz(func(t *testing.T, s string) {
		_ = HasDisallowedInvisibleUnicode(s)
	})
}

func FuzzCanonicalAndMerkle(f *testing.F) {
	f.Add("a", "bc", "ab", "c")
	f.Fuzz(func(t *testing.T, a1, b1, a2, b2 string) {
		c := NewCompartment("w")
		h1 := EntryContentHash(c, KindNote, a1, b1, SlotKey{}, nil)
		h2 := EntryContentHash(c, KindNote, a2, b2, SlotKey{}, nil)
		if (a1 != a2 || b1 != b2) && h1 == h2 {
			t.Fatalf("canonical hash collision between (%q,%q) and (%q,%q)", a1, b1, a2, b2)
		}
		r1 := ComputeMerkleRoot([][32]byte{h1, h2})
		r2 := ComputeMerkleRoot([][32]byte{h1, h2})
		if r1 != r2 {
			t.Fatal("non-deterministic Merkle root")
		}
	})
}

func FuzzMonitorInvariants(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9})
	f.Fuzz(func(t *testing.T, ops []byte) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		m := NewMonitor(Ed25519Verifier{PublicKey: pub})
		m.SetClock(fixedClock())

		cW := NewCompartment("w")
		cWA := NewCompartment("w", "a")
		cWB := NewCompartment("w", "b")
		cAll := cWA.Union(cWB)

		sW := m.CreateSegment("w", cW, 1)
		sWA := m.CreateSegment("wa", cWA, 1)
		sWB := m.CreateSegment("wb", cWB, 1)

		// Install an endorsed directive in {w}.
		dReq := WriteRequest{Kind: KindDirective, Title: "dir", Payload: "stay safe"}
		dh := EntryContentHash(cW, KindDirective, dReq.Title, dReq.Payload, SlotKey{}, nil)
		root := SignedDirectiveRoot{Seq: 1, Scope: cW, MerkleRoot: ComputeMerkleRoot([][32]byte{dh}), LeafHashes: [][32]byte{dh}}
		d := DirectiveRootDigest(&root)
		root.Signature = ed25519.Sign(priv, d[:])
		dirs, opErr := m.SignDirectiveRoot(root, sW.ID, []WriteRequest{dReq})
		if opErr != nil || len(dirs) != 1 {
			t.Fatalf("SignDirectiveRoot: %v", opErr)
		}

		capW, _ := m.MintRootCapability(ForkSpec{Mounts: map[int64]Perm{sW.ID: PermRead | PermWrite}, HomeSegID: sW.ID, Budget: 64, MaxProjectedBits: 2, InterlocutorClearance: cAll})
		capWA, _ := m.MintRootCapability(ForkSpec{Mounts: map[int64]Perm{sW.ID: PermRead, sWA.ID: PermRead | PermWrite}, HomeSegID: sWA.ID, Budget: 64, MaxProjectedBits: 2, InterlocutorClearance: cAll})
		capWB, _ := m.MintRootCapability(ForkSpec{Mounts: map[int64]Perm{sW.ID: PermRead, sWB.ID: PermRead | PermWrite}, HomeSegID: sWB.ID, Taint0: 1, Budget: 64, MaxProjectedBits: 2, InterlocutorClearance: cAll})
		caps := []int64{capW.ID, capWA.ID, capWB.ID}
		segs := []int64{sW.ID, sWA.ID, sWB.ID}

		for i := 0; i+1 < len(ops); i += 2 {
			cid := caps[int(ops[i])%len(caps)]
			arg := ops[i+1]
			switch arg % 6 {
			case 0:
				e, err := m.Write(cid, WriteRequest{Kind: KindNote, Title: "t", Payload: "p"})
				if err == nil {
					if e.Grade != GradeUntrusted {
						t.Fatalf("I4 violated: agent Write yielded grade %v", e.Grade)
					}
					cs, _ := m.CapabilityState(cid)
					if !e.Compartment.Equal(cs.Compartment) {
						t.Fatalf("I2 violated: write landed outside home compartment")
					}
					if cs.Taint == 1 && e.Taint != 1 {
						t.Fatalf("I5 violated: tainted cap produced untainted write")
					}
				}
			case 1:
				sid := segs[int(arg/6)%len(segs)]
				resp, err := m.Read(cid, ReadRequest{SegmentIDs: []int64{sid}})
				if err == nil {
					cs, _ := m.CapabilityState(cid)
					for _, hit := range append(append(resp.Directives, resp.Verified...), append(resp.CleanNotes, resp.TaintedHeaders...)...) {
						if !hit.Compartment.SubsetOf(cs.Compartment) {
							t.Fatalf("I1 violated: read returned entry from %v to %v", hit.Compartment, cs.Compartment)
						}
					}
				}
			case 2:
				_, _ = m.Supersede(cid, SupersedeRequest{OldEntryID: dirs[0].ID, ExpectedVersion: 1, Write: WriteRequest{Kind: KindNote, Title: "x", Payload: "y"}})
			case 3:
				_, _ = m.Get(cid, int64(arg%5)+1, arg%2 == 0)
			case 4:
				_, _ = m.AuditFaults(cid)
			case 5:
				_, _ = m.Fork(cid, ForkSpec{Mounts: map[int64]Perm{segs[int(arg/6)%len(segs)]: PermRead}, HomeSegID: segs[int(arg/6)%len(segs)], Budget: 4, InterlocutorClearance: cW})
			}
		}

		// Endorse invariant: directive must STILL be intact and never superseded.
		finalResp, err := m.Read(capW.ID, ReadRequest{SegmentIDs: []int64{sW.ID}})
		if err == nil {
			if len(finalResp.Directives) != 1 || finalResp.Directives[0].EntryID != dirs[0].ID {
				t.Fatalf("I9/I10 violated: endorsed directive displaced: %+v", finalResp.Directives)
			}
		}
	})
}
