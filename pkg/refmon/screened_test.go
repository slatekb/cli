package refmon

import (
	"slices"
	"testing"
	"time"
)

func TestTaintLevelHelper(t *testing.T) {
	if got := TaintLevel(0, false); got != "clean" {
		t.Fatalf("TaintLevel(0, false) = %q, want clean", got)
	}
	if got := TaintLevel(0, true); got != "screened" {
		t.Fatalf("TaintLevel(0, true) = %q, want screened", got)
	}
	if got := TaintLevel(1, false); got != "tainted" {
		t.Fatalf("TaintLevel(1, false) = %q, want tainted", got)
	}
	if got := TaintLevel(1, true); got != "tainted" {
		t.Fatalf("TaintLevel(1, true) = %q, want tainted", got)
	}
}

func TestScreenedPullTreeStickyAndHypothesisShelf(t *testing.T) {
	signer := newTestSigner(t)
	m := NewMonitor(signer.Verifier())
	m.SetClock(fixedClock())

	compW := NewCompartment("w")
	seg := m.CreateSegment("workspace", compW, 1)

	// External tainted writer posts a tainted hypothesis note.
	taintedWriter, opErr := m.MintRootCapability(ForkSpec{
		Mounts:                map[int64]Perm{seg.ID: PermRead | PermWrite},
		HomeSegID:             seg.ID,
		Taint0:                1,
		Budget:                10,
		InterlocutorClearance: compW,
	})
	if opErr != nil {
		t.Fatalf("mint taintedWriter: %v", opErr)
	}
	taintedEntry, opErr := m.Write(taintedWriter.ID, WriteRequest{
		Kind:    KindNote,
		Title:   "external-bug-report",
		Payload: "repro: retry loop skips backoff on HTTP 429",
		Tags:    []string{"bug", "external"},
	})
	if opErr != nil {
		t.Fatalf("write taintedEntry: %v", opErr)
	}

	// Clean root + child capability in the same RootID holder tree.
	cleanRoot, opErr := m.MintRootCapability(ForkSpec{
		Mounts:                map[int64]Perm{seg.ID: PermRead | PermWrite},
		HomeSegID:             seg.ID,
		Budget:                10,
		InterlocutorClearance: compW,
	})
	if opErr != nil {
		t.Fatalf("mint cleanRoot: %v", opErr)
	}
	cleanChild, opErr := m.Fork(cleanRoot.ID, ForkSpec{
		Mounts:                map[int64]Perm{seg.ID: PermRead | PermWrite},
		HomeSegID:             seg.ID,
		Budget:                10,
		InterlocutorClearance: compW,
	})
	if opErr != nil {
		t.Fatalf("fork cleanChild: %v", opErr)
	}

	// Clean note written before pulling stays on CleanNotes shelf.
	cleanNote, opErr := m.Write(cleanRoot.ID, WriteRequest{
		Kind:    KindNote,
		Title:   "verified-clean-note",
		Payload: "baseline clean note",
		Tags:    []string{"clean"},
	})
	if opErr != nil || cleanNote.Screened || cleanNote.Taint != 0 {
		t.Fatalf("write cleanNote: entry=%+v err=%v", cleanNote, opErr)
	}

	// Pulling a clean note via PullScreened MUST NOT set Screened.
	ch, opErr := m.PullScreened(cleanChild.ID, cleanNote.ID)
	if opErr != nil || ch.Screened || ch.Body != "baseline clean note" {
		t.Fatalf("PullScreened on clean note: hit=%+v err=%v", ch, opErr)
	}
	stChild, _ := m.CapabilityState(cleanChild.ID)
	stRoot, _ := m.CapabilityState(cleanRoot.ID)
	if stChild.Screened || stRoot.Screened || stChild.Taint != 0 || stRoot.Taint != 0 {
		t.Fatalf("PullScreened on clean note altered state: root=%+v child=%+v", stRoot, stChild)
	}

	// Pulling tainted entry via PullScreened on child marks entire RootID tree Screened=true
	// WITHOUT setting Taint=1, and returns full body + Screened=true + HeaderOnly=false.
	pulled, opErr := m.PullScreened(cleanChild.ID, taintedEntry.ID)
	if opErr != nil {
		t.Fatalf("PullScreened on tainted entry failed: %v", opErr)
	}
	if pulled.HeaderOnly || !pulled.Screened || pulled.Body != taintedEntry.Payload || pulled.Title != taintedEntry.Title {
		t.Fatalf("unexpected PullScreened hit: %+v", pulled)
	}
	stChild, _ = m.CapabilityState(cleanChild.ID)
	stRoot, _ = m.CapabilityState(cleanRoot.ID)
	if !stChild.Screened || !stRoot.Screened {
		t.Fatalf("H1 tree-sticky Screened failed: root=%+v child=%+v", stRoot, stChild)
	}
	if stChild.Taint != 0 || stRoot.Taint != 0 {
		t.Fatalf("PullScreened must NOT set Taint=1: root=%+v child=%+v", stRoot, stChild)
	}
	if TaintLevel(stChild.Taint, stChild.Screened) != "screened" {
		t.Fatalf("expected TaintLevel=screened, got %s", TaintLevel(stChild.Taint, stChild.Screened))
	}

	// Notes written by a screened capability land on ScreenedNotes (Screened=true, Taint=0).
	screenedNote, opErr := m.Write(cleanRoot.ID, WriteRequest{
		Kind:    KindNote,
		Title:   "hypothesis-fix-plan",
		Payload: "add exponential backoff to retry.py",
		Tags:    []string{"hypothesis"},
	})
	if opErr != nil || !screenedNote.Screened || screenedNote.Taint != 0 {
		t.Fatalf("expected Screened=true Taint=0 entry, got entry=%+v err=%v", screenedNote, opErr)
	}

	// A fresh clean observer (unrelated RootID) sees ScreenedNotes ONLY as redacted stubs
	// (formal noninterference) and CleanNotes unchanged.
	observer, opErr := m.MintRootCapability(ForkSpec{
		Mounts:                map[int64]Perm{seg.ID: PermRead | PermWrite},
		HomeSegID:             seg.ID,
		Budget:                10,
		InterlocutorClearance: compW,
	})
	if opErr != nil {
		t.Fatalf("mint observer: %v", opErr)
	}
	obsResp, opErr := m.Read(observer.ID, ReadRequest{})
	if opErr != nil {
		t.Fatalf("observer Read: %v", opErr)
	}
	if len(obsResp.CleanNotes) != 1 || obsResp.CleanNotes[0].EntryID != cleanNote.ID {
		t.Fatalf("expected 1 clean note, got %+v", obsResp.CleanNotes)
	}
	if len(obsResp.ScreenedNotes) != 1 {
		t.Fatalf("expected 1 screened note stub, got %+v", obsResp.ScreenedNotes)
	}
	stub := obsResp.ScreenedNotes[0]
	if !stub.HeaderOnly || stub.Title != "[screened]" || stub.Body != "" || stub.Tags != nil || !stub.Screened {
		t.Fatalf("clean reader leaked screened note fields: %+v", stub)
	}
	// Clean observer stays clean after Read.
	stObs, _ := m.CapabilityState(observer.ID)
	if stObs.Screened || stObs.Taint != 0 {
		t.Fatalf("observer state mutated on Read: %+v", stObs)
	}

	// Clean observer calling Get(..., raw=false) on screened note also gets redacted stub.
	getStub, opErr := m.Get(observer.ID, screenedNote.ID, false)
	if opErr != nil || !getStub.HeaderOnly || getStub.Title != "[screened]" || getStub.Body != "" || getStub.Tags != nil {
		t.Fatalf("clean Get(raw=false) leaked screened note: hit=%+v err=%v", getStub, opErr)
	}

	// Screened reader sees full ScreenedNotes in Read.
	scrResp, opErr := m.Read(cleanChild.ID, ReadRequest{})
	if opErr != nil {
		t.Fatalf("screened Read: %v", opErr)
	}
	if len(scrResp.ScreenedNotes) != 1 {
		t.Fatalf("expected 1 full screened note, got %+v", scrResp.ScreenedNotes)
	}
	full := scrResp.ScreenedNotes[0]
	if full.HeaderOnly || full.Title != screenedNote.Title || full.Body != screenedNote.Payload || !slices.Equal(full.Tags, []string{"hypothesis"}) {
		t.Fatalf("screened reader did not receive full screened note: %+v", full)
	}

	// Tainted reader also sees full ScreenedNotes in Read (already >= taint=s).
	taintResp, opErr := m.Read(taintedWriter.ID, ReadRequest{})
	if opErr != nil || len(taintResp.ScreenedNotes) != 1 || taintResp.ScreenedNotes[0].HeaderOnly || taintResp.ScreenedNotes[0].Body != screenedNote.Payload {
		t.Fatalf("tainted reader should see full ScreenedNotes: resp=%+v err=%v", taintResp, opErr)
	}

	// I6 monotone integrity: screened capability CANNOT supersede a clean note!
	_, supErr := m.Supersede(cleanRoot.ID, SupersedeRequest{
		OldEntryID:      cleanNote.ID,
		ExpectedVersion: cleanNote.Version,
		Write: WriteRequest{
			Kind:    KindNote,
			Title:   "overwrite-clean",
			Payload: "laundered content",
		},
	})
	if supErr == nil || supErr.Behavior != BehaviorDenied || supErr.Code != ReasonPerm {
		t.Fatalf("I6 violated: screened cap superseded clean note: err=%v", supErr)
	}

	// Screened capability CAN supersede a screened note (and result stays Screened=true).
	supScreened, supErr := m.Supersede(cleanRoot.ID, SupersedeRequest{
		OldEntryID:      screenedNote.ID,
		ExpectedVersion: screenedNote.Version,
		Write: WriteRequest{
			Kind:    KindNote,
			Title:   "hypothesis-fix-plan-v2",
			Payload: "refined backoff plan",
		},
	})
	if supErr != nil || !supScreened.Screened || supScreened.Taint != 0 || supScreened.Version != 2 {
		t.Fatalf("screened supersede of screened note failed: entry=%+v err=%v", supScreened, supErr)
	}

	// Monotonic Fork: child forked from screened parent inherits Screened=true even if spec.Screened=false.
	forkedFromScreened, opErr := m.Fork(cleanRoot.ID, ForkSpec{
		Mounts:                map[int64]Perm{seg.ID: PermRead},
		HomeSegID:             seg.ID,
		Budget:                5,
		InterlocutorClearance: compW,
		Screened:              false,
	})
	if opErr != nil || !forkedFromScreened.Screened || forkedFromScreened.Taint != 0 {
		t.Fatalf("monotonic Screened inheritance failed on Fork: cap=%+v err=%v", forkedFromScreened, opErr)
	}
}

func TestDenyScreenedPullMonotonicInheritance(t *testing.T) {
	signer := newTestSigner(t)
	m := NewMonitor(signer.Verifier())
	m.SetClock(fixedClock())

	compW := NewCompartment("w")
	seg := m.CreateSegment("workspace", compW, 1)

	taintedWriter, _ := m.MintRootCapability(ForkSpec{
		Mounts: map[int64]Perm{seg.ID: PermRead | PermWrite}, HomeSegID: seg.ID, Taint0: 1, TTL: 24 * time.Hour, Budget: 10, InterlocutorClearance: compW,
	})
	taintedNote, _ := m.Write(taintedWriter.ID, WriteRequest{Kind: KindNote, Title: "ext", Payload: "untrusted"})

	strictRoot, opErr := m.MintRootCapability(ForkSpec{
		Mounts:                map[int64]Perm{seg.ID: PermRead | PermWrite},
		HomeSegID:             seg.ID,
		Budget:                10,
		InterlocutorClearance: compW,
		DenyScreenedPull:      true,
	})
	if opErr != nil || !strictRoot.DenyScreenedPull {
		t.Fatalf("mint strictRoot: cap=%+v err=%v", strictRoot, opErr)
	}

	// PullScreened MUST be denied with EDENIED:EPERM + fault charge without setting Screened.
	hit, opErr := m.PullScreened(strictRoot.ID, taintedNote.ID)
	if hit != nil || opErr == nil || opErr.Behavior != BehaviorDenied || opErr.Code != ReasonPerm {
		t.Fatalf("expected EDENIED:EPERM on DenyScreenedPull, got hit=%+v err=%v", hit, opErr)
	}
	st, _ := m.CapabilityState(strictRoot.ID)
	if st.Screened || st.Taint != 0 || st.FaultsUsed != 1 {
		t.Fatalf("expected clean state and FaultsUsed=1 after denied pull, got %+v", st)
	}

	// Monotonic Fork: child trying DenyScreenedPull=false MUST keep DenyScreenedPull=true.
	child, opErr := m.Fork(strictRoot.ID, ForkSpec{
		Mounts:                map[int64]Perm{seg.ID: PermRead},
		HomeSegID:             seg.ID,
		Budget:                5,
		InterlocutorClearance: compW,
		DenyScreenedPull:      false,
	})
	if opErr != nil || !child.DenyScreenedPull {
		t.Fatalf("monotonic DenyScreenedPull failed on Fork: cap=%+v err=%v", child, opErr)
	}
	if hit, opErr := m.PullScreened(child.ID, taintedNote.ID); hit != nil || opErr == nil || opErr.Code != ReasonPerm {
		t.Fatalf("expected child PullScreened denied, got hit=%+v err=%v", hit, opErr)
	}
}

func TestRevokeTraversesScreenedNotesAndIssuesESTALE(t *testing.T) {
	signer := newTestSigner(t)
	m := NewMonitor(signer.Verifier())
	m.SetClock(fixedClock())

	compW := NewCompartment("w")
	seg := m.CreateSegment("workspace", compW, 1)

	taintedWriter, _ := m.MintRootCapability(ForkSpec{
		Mounts: map[int64]Perm{seg.ID: PermRead | PermWrite}, HomeSegID: seg.ID, Taint0: 1, TTL: 24 * time.Hour, Budget: 10, InterlocutorClearance: compW,
	})
	worker1, _ := m.MintRootCapability(ForkSpec{
		Mounts: map[int64]Perm{seg.ID: PermRead | PermWrite}, HomeSegID: seg.ID, Budget: 10, InterlocutorClearance: compW,
	})
	worker2, _ := m.MintRootCapability(ForkSpec{
		Mounts: map[int64]Perm{seg.ID: PermRead | PermWrite}, HomeSegID: seg.ID, Budget: 10, InterlocutorClearance: compW,
	})

	// Hop 0: tainted writer writes E0.
	e0, _ := m.Write(taintedWriter.ID, WriteRequest{Kind: KindNote, Title: "poisoned-input", Payload: "bad hypothesis"})
	// Hop 1: worker1 pulls E0 (becomes screened) and writes screened note E1.
	if _, opErr := m.PullScreened(worker1.ID, e0.ID); opErr != nil {
		t.Fatalf("worker1 PullScreened(e0): %v", opErr)
	}
	e1, opErr := m.Write(worker1.ID, WriteRequest{Kind: KindNote, Title: "screened-summary", Payload: "derived from e0"})
	if opErr != nil || !e1.Screened {
		t.Fatalf("worker1 Write e1: entry=%+v err=%v", e1, opErr)
	}
	// Hop 2: worker2 pulls screened note E1 and writes screened note E2.
	if _, opErr := m.PullScreened(worker2.ID, e1.ID); opErr != nil {
		t.Fatalf("worker2 PullScreened(e1): %v", opErr)
	}
	e2, opErr := m.Write(worker2.ID, WriteRequest{Kind: KindNote, Title: "second-hop-screened", Payload: "derived from e1"})
	if opErr != nil || !e2.Screened {
		t.Fatalf("worker2 Write e2: entry=%+v err=%v", e2, opErr)
	}

	// Revoke E0: screened notes are NOT firewalls; BFS reports E1 and E2 in DownstreamReport,
	// and issues terminal ESTALE to direct readers of E0 (worker1) matching server revoke parity (M7).
	rep, opErr := m.RevokeEntry(e0.ID)
	if opErr != nil {
		t.Fatalf("RevokeEntry(e0): %v", opErr)
	}
	if !slices.Equal(rep.NotifiedReaders, []int64{worker1.ID}) {
		t.Fatalf("expected direct reader [%d] in NotifiedReaders, got %v", worker1.ID, rep.NotifiedReaders)
	}
	for _, wantEntry := range []int64{e1.ID, e2.ID} {
		if !slices.Contains(rep.DownstreamReport, wantEntry) {
			t.Fatalf("expected screened entry %d in DownstreamReport, got %v", wantEntry, rep.DownstreamReport)
		}
	}

	// Direct reader worker1 receives terminal ESTALE on subsequent calls (including PullScreened).
	if _, err := m.PullScreened(worker1.ID, e1.ID); err == nil || err.Behavior != BehaviorStale || err.Code != ReasonStale {
		t.Fatalf("worker1 expected ESTALE on PullScreened, got %v", err)
	}
	if _, err := m.Read(worker1.ID, ReadRequest{}); err == nil || err.Behavior != BehaviorStale || err.Code != ReasonStale {
		t.Fatalf("worker1 expected terminal ESTALE on Read, got %v", err)
	}
}

func TestAuditH5H6H7M3M7InModel(t *testing.T) {
	signer := newTestSigner(t)
	m := NewMonitor(signer.Verifier())
	curTime := fixedClock()()
	m.SetClock(func() time.Time { return curTime })

	compW := NewCompartment("w")
	seg := m.CreateSegment("workspace", compW, 1)

	taintedWriter, _ := m.MintRootCapability(ForkSpec{
		Mounts: map[int64]Perm{seg.ID: PermRead | PermWrite}, HomeSegID: seg.ID, Taint0: 1, TTL: 24 * time.Hour, Budget: 10, InterlocutorClearance: compW,
	})
	taintedNote, _ := m.Write(taintedWriter.ID, WriteRequest{
		Kind: KindNote, Title: "secret-canary", Payload: "alpha_canary_token_999",
	})

	// H5: DenyRawTainted blocks PullScreened on taint=1 entry without setting Screened.
	noRawCap, _ := m.MintRootCapability(ForkSpec{
		Mounts: map[int64]Perm{seg.ID: PermRead | PermWrite}, HomeSegID: seg.ID, Budget: 10, InterlocutorClearance: compW,
		DenyRawTainted: true,
	})
	if hit, opErr := m.PullScreened(noRawCap.ID, taintedNote.ID); hit != nil || opErr == nil || opErr.Code != ReasonPerm {
		t.Fatalf("H5 violated: DenyRawTainted cap pulled tainted entry via PullScreened: hit=%+v err=%v", hit, opErr)
	}
	if st, _ := m.CapabilityState(noRawCap.ID); st.Screened || st.Taint != 0 {
		t.Fatalf("H5 violated: DenyRawTainted state mutated: %+v", st)
	}

	// Create a screened note from a normal cap that pulls taintedNote.
	root, _ := m.MintRootCapability(ForkSpec{
		Mounts: map[int64]Perm{seg.ID: PermRead | PermWrite}, HomeSegID: seg.ID, Budget: 10, InterlocutorClearance: compW,
	})
	// Fork a DenyScreenedPull child BEFORE parent pulls (H7).
	strictSibling, _ := m.Fork(root.ID, ForkSpec{
		Mounts: map[int64]Perm{seg.ID: PermRead}, HomeSegID: seg.ID, Budget: 10, InterlocutorClearance: compW,
		DenyScreenedPull: true,
	})
	// Also fork a tainted + DenyScreenedPull child (H7).
	taintedStrict, _ := m.Fork(root.ID, ForkSpec{
		Mounts: map[int64]Perm{seg.ID: PermRead}, HomeSegID: seg.ID, Taint0: 1, Budget: 10, InterlocutorClearance: compW,
		DenyScreenedPull: true,
	})

	if _, err := m.PullScreened(root.ID, taintedNote.ID); err != nil {
		t.Fatalf("root PullScreened: %v", err)
	}
	screenedNote, err := m.Write(root.ID, WriteRequest{
		Kind: KindNote, Title: "screened-canary", Payload: "beta_screened_canary_777",
	})
	if err != nil || !screenedNote.Screened {
		t.Fatalf("write screenedNote: %+v %v", screenedNote, err)
	}

	// H7: strictSibling and taintedStrict MUST still get redacted [screened] stubs on Read & Get,
	// and EDENIED:EPERM on Get(raw=true).
	for _, cid := range []int64{strictSibling.ID, taintedStrict.ID} {
		resp, opErr := m.Read(cid, ReadRequest{})
		if opErr != nil || len(resp.ScreenedNotes) != 1 || !resp.ScreenedNotes[0].HeaderOnly || resp.ScreenedNotes[0].Title != "[screened]" {
			t.Fatalf("H7 violated on Read for cap %d: resp=%+v err=%v", cid, resp, opErr)
		}
		gh, opErr := m.Get(cid, screenedNote.ID, false)
		if opErr != nil || !gh.HeaderOnly || gh.Title != "[screened]" || gh.Body != "" {
			t.Fatalf("H7 violated on Get(raw=false) for cap %d: hit=%+v err=%v", cid, gh, opErr)
		}
		if _, opErr := m.Get(cid, screenedNote.ID, true); opErr == nil || opErr.Code != ReasonPerm {
			t.Fatalf("H7 violated on Get(raw=true) for cap %d: err=%v", cid, opErr)
		}
	}

	// M3: Clean observer querying a keyword present/absent in screened or tainted notes
	// gets identical stubs (zero keyword oracle) and zero ContentHash.
	cleanObs, _ := m.MintRootCapability(ForkSpec{
		Mounts: map[int64]Perm{seg.ID: PermRead | PermWrite}, HomeSegID: seg.ID, Budget: 10, InterlocutorClearance: compW,
		MaxProjectedBits: 2.5,
	})
	rMatch, _ := m.Read(cleanObs.ID, ReadRequest{Query: "beta_screened_canary_777"})
	rMiss, _ := m.Read(cleanObs.ID, ReadRequest{Query: "nonexistent_word_zzz"})
	if len(rMatch.ScreenedNotes) != len(rMiss.ScreenedNotes) || len(rMatch.ScreenedNotes) != 1 {
		t.Fatalf("M3 keyword oracle on screened_notes: match=%d miss=%d", len(rMatch.ScreenedNotes), len(rMiss.ScreenedNotes))
	}
	if len(rMatch.TaintedHeaders) != len(rMiss.TaintedHeaders) || len(rMatch.TaintedHeaders) != 1 {
		t.Fatalf("M3 keyword oracle on tainted_headers: match=%d miss=%d", len(rMatch.TaintedHeaders), len(rMiss.TaintedHeaders))
	}
	var zeroHash [32]byte
	if rMatch.ScreenedNotes[0].ContentHash != zeroHash || rMatch.TaintedHeaders[0].ContentHash != zeroHash {
		t.Fatalf("M3 hash leak on redacted stubs: screened=%x tainted=%x", rMatch.ScreenedNotes[0].ContentHash, rMatch.TaintedHeaders[0].ContentHash)
	}

	// H6: ProjectClosedType on a screened entry MUST charge bits and flip taint past budget!
	t1, pErr := m.ProjectClosedType(cleanObs.ID, screenedNote.ID, 4) // 2 bits <= 2.5
	if pErr != nil || t1 {
		t.Fatalf("first projection (2 bits): tainted=%v err=%v", t1, pErr)
	}
	t2, pErr := m.ProjectClosedType(cleanObs.ID, screenedNote.ID, 2) // +1 bit = 3 > 2.5 -> tainted!
	if pErr != nil || !t2 {
		t.Fatalf("H6 violated: second projection on screened note did not charge bits / flip taint: tainted=%v err=%v", t2, pErr)
	}

	// M7: Time ordering on revoke: an entry written BEFORE a capability's receipt hour
	// MUST NOT appear in DownstreamReport.
	earlyWriter, _ := m.MintRootCapability(ForkSpec{
		Mounts: map[int64]Perm{seg.ID: PermRead | PermWrite}, HomeSegID: seg.ID, TTL: 24 * time.Hour, Budget: 10, InterlocutorClearance: compW,
	})
	earlyEntry, _ := m.Write(earlyWriter.ID, WriteRequest{Kind: KindNote, Title: "written-earlier", Payload: "before reading"})
	// Advance clock by 2 hours, then earlyWriter reads a later note which gets revoked.
	curTime = curTime.Add(2 * time.Hour)
	targetNote, _ := m.Write(taintedWriter.ID, WriteRequest{Kind: KindNote, Title: "later-poison", Payload: "bad"})
	_, _ = m.PullScreened(earlyWriter.ID, targetNote.ID)
	afterEntry, _ := m.Write(earlyWriter.ID, WriteRequest{Kind: KindNote, Title: "written-after", Payload: "after reading"})
	revRep, revErr := m.RevokeEntry(targetNote.ID)
	if revErr != nil {
		t.Fatalf("RevokeEntry(targetNote): %v", revErr)
	}
	if slices.Contains(revRep.DownstreamReport, earlyEntry.ID) {
		t.Fatalf("M7 violated: entry written before receipt hour appeared in DownstreamReport: %v", revRep.DownstreamReport)
	}
	if !slices.Contains(revRep.DownstreamReport, afterEntry.ID) {
		t.Fatalf("M7 violated: entry written after receipt hour missing from DownstreamReport: %v", revRep.DownstreamReport)
	}
}
