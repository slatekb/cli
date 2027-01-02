package refmon

import (
	"math"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	MaxDirectiveBytes = 2048
	MaxShareBytes     = 2048
)

// RepoPolicy registers a human-gated repository and its protected ref/allowlist
// for deterministic verified fact extraction (I4, I8).
type RepoPolicy struct {
	Repo            string
	Compartment     Compartment
	ProtectedRef    string
	AllowedPrefixes []string
	// AncestorCommits maps protectedRef -> set of verified ancestor commits.
	AncestorCommits map[string]bool
	// HeadBlobs maps path -> current blob SHA-256 at head(ProtectedRef).
	HeadBlobs map[string][32]byte
}

// ExtractorFunc deterministically computes a verified fact payload from
// (repo, commit, path, symbol) with zero free-text prose (I4).
type ExtractorFunc func(repo, commit, path, symbol string) (payload string, blobHash [32]byte, ok bool)

// WriteRequest submits an entry to the caller's home segment (I2).
type WriteRequest struct {
	Kind    Kind
	Title   string
	Payload string
	Tags    []string
	Parents []int64 // required non-empty anchored same-compartment IDs for KindDerived (I7)
}

// SupersedeRequest atomically supersedes an existing entry with mandatory CAS (I6).
type SupersedeRequest struct {
	OldEntryID      int64
	ExpectedVersion int64
	Write           WriteRequest
}

// ReadRequest queries accessible mounted segments (I1, I9).
type ReadRequest struct {
	SegmentIDs []int64 // optional subset of mounted segments; empty = all readable mounts
	Query      string
	Limit      int
}

// Monitor is the Formalism v3 Reference Monitor enforcing invariants I1-I14.
type Monitor struct {
	mu           sync.Mutex
	now          func() time.Time
	humanKey     HumanVerifier
	nextSegID    int64
	nextCapID    int64
	nextFaultSeq int64
	segNextSeq   map[int64]int64 // per-segment entry sequence (prevents cross-compartment ID side-channel)

	segments        map[int64]*Segment
	caps            map[int64]*Capability
	entries         map[int64]*Entry
	slotIndex       map[SlotKey]int64 // canonical extractor slot -> current verified entry ID
	repos           map[string]*RepoPolicy
	extractors      map[string]ExtractorFunc
	directiveRoots  map[string]*SignedDirectiveRoot // scope canonical string -> latest root
	endorsedHashes  map[[32]byte]Compartment        // active signed leaf hash -> root scope
	faults          []FaultRecord
	receipts        map[int64]map[int64]ReadReceipt // capID -> entryID -> receipt
	pendingStale    map[int64]bool                  // capID -> needs ESTALE shootdown on next call
	capChildren     map[int64][]int64
	suspendedNotice map[int64]bool // capID -> whether suspension fault was already recorded
}

// NewMonitor initializes a clean Reference Monitor with a pinned human key verifier.
func NewMonitor(human HumanVerifier) *Monitor {
	return &Monitor{
		now:             time.Now,
		humanKey:        human,
		segments:        make(map[int64]*Segment),
		segNextSeq:      make(map[int64]int64),
		caps:            make(map[int64]*Capability),
		entries:         make(map[int64]*Entry),
		slotIndex:       make(map[SlotKey]int64),
		repos:           make(map[string]*RepoPolicy),
		extractors:      make(map[string]ExtractorFunc),
		directiveRoots:  make(map[string]*SignedDirectiveRoot),
		endorsedHashes:  make(map[[32]byte]Compartment),
		receipts:        make(map[int64]map[int64]ReadReceipt),
		pendingStale:    make(map[int64]bool),
		capChildren:     make(map[int64][]int64),
		suspendedNotice: make(map[int64]bool),
	}
}

// SetClock injects a deterministic clock for testing and model checking.
func (m *Monitor) SetClock(fn func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.now = fn
}

// CreateSegment creates a compartment-labelled segment.
func (m *Monitor) CreateSegment(name string, comp Compartment, ownerID int64) *Segment {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextSegID++
	s := &Segment{
		ID:          m.nextSegID,
		Name:        name,
		Compartment: comp,
		OwnerID:     ownerID,
	}
	m.segments[s.ID] = s
	return cloneSegment(s)
}

// RegisterRepo registers a protected human-gated repository policy (I4, I8).
func (m *Monitor) RegisterRepo(p RepoPolicy) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := p
	cp.AllowedPrefixes = append([]string(nil), p.AllowedPrefixes...)
	cp.AncestorCommits = make(map[string]bool, len(p.AncestorCommits))
	for k, v := range p.AncestorCommits {
		cp.AncestorCommits[k] = v
	}
	cp.HeadBlobs = make(map[string][32]byte, len(p.HeadBlobs))
	for k, v := range p.HeadBlobs {
		cp.HeadBlobs[k] = v
	}
	m.repos[p.Repo] = &cp
}

// UpdateRepoHead updates the monitor's view of head(ref) blob hashes (I8).
func (m *Monitor) UpdateRepoHead(repo, path string, blobHash [32]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.repos[repo]; ok {
		r.HeadBlobs[path] = blobHash
	}
}

// RegisterExtractor registers a deterministic extractor in the fixed registry (I4).
func (m *Monitor) RegisterExtractor(name string, fn ExtractorFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.extractors[name] = fn
}

// MintRootCapability creates a top-level capability enforcing I1-I3 and I12.
func (m *Monitor) MintRootCapability(spec ForkSpec) (*Capability, *OpError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	home, ok := m.segments[spec.HomeSegID]
	if !ok {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonNoMap}
	}
	cCap := home.Compartment
	// I3: net => C_cap = empty, and C_cap <= clearance(interlocutor).
	if spec.Net && !cCap.IsEmpty() {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonPerm}
	}
	if !cCap.SubsetOf(spec.InterlocutorClearance) {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonPerm}
	}
	// Validate mounts: every readable mount must satisfy C(s) <= C_cap;
	// writable mounts are restricted to home (I2: writes land in home).
	mounts := make(map[int64]Perm, len(spec.Mounts))
	for sid, perm := range spec.Mounts {
		seg, exists := m.segments[sid]
		if !exists {
			return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonNoMap}
		}
		if (perm&PermRead) != 0 && !seg.Compartment.SubsetOf(cCap) {
			return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonNoMap}
		}
		if (perm&PermWrite) != 0 && sid != spec.HomeSegID {
			return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonPerm}
		}
		mounts[sid] = perm
	}
	if spec.Budget <= 0 {
		spec.Budget = 5
	}
	if spec.TTL <= 0 {
		spec.TTL = time.Hour
	}
	t0 := uint8(0)
	if spec.Taint0 != 0 {
		t0 = 1
	}
	m.nextCapID++
	capObj := &Capability{
		ID:                    m.nextCapID,
		RootID:                m.nextCapID,
		ParentID:              0,
		Mounts:                mounts,
		HomeSegID:             spec.HomeSegID,
		Compartment:           cCap,
		Net:                   spec.Net,
		Taint0:                t0,
		Taint:                 t0,
		Screened:              spec.Screened,
		MaxProjectedBits:      spec.MaxProjectedBits,
		ExpiresAt:             m.now().Add(spec.TTL),
		Budget:                spec.Budget,
		BoundKeyID:            spec.BoundKeyID,
		InterlocutorClearance: spec.InterlocutorClearance,
		DenyRawTainted:        spec.DenyRawTainted,
		DenyScreenedPull:      spec.DenyScreenedPull,
	}
	m.caps[capObj.ID] = capObj
	return cloneCap(capObj), nil
}

// Fork mints an attenuated child capability enforcing I3 and I12:
// child <= parent componentwise. When called by a capability itself,
// Fork refuses downward compartment changes and Net amplification (C1:
// only the control plane may mint a lower-compartment capability).
func (m *Monitor) Fork(parentID int64, spec ForkSpec) (*Capability, *OpError) {
	return m.forkInternal(parentID, spec, false)
}

// ControlFork mints a child capability from the trusted control plane,
// permitting compartment attenuation (C_child <= C_parent) when authorized.
func (m *Monitor) ControlFork(parentID int64, spec ForkSpec) (*Capability, *OpError) {
	return m.forkInternal(parentID, spec, true)
}

func (m *Monitor) forkInternal(parentID int64, spec ForkSpec, fromControlPlane bool) (*Capability, *OpError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	parent, err := m.activeCapLocked(parentID)
	if err != nil {
		return nil, err
	}
	home, ok := m.segments[spec.HomeSegID]
	if !ok {
		return nil, m.recordFaultLocked(parent, ReasonNoMap)
	}
	cChild := home.Compartment
	// C1: an agent capability must NEVER fork downward in compartment or enable Net
	// (otherwise it becomes an unsigned write-down from C_parent to C_child!).
	if !fromControlPlane && (!cChild.Equal(parent.Compartment) || (spec.Net && !parent.Net)) {
		return nil, m.recordFaultLocked(parent, ReasonPerm)
	}
	// I12: C_child <= C_parent, clearance_child <= clearance_parent.
	if !cChild.SubsetOf(parent.Compartment) {
		return nil, m.recordFaultLocked(parent, ReasonPerm)
	}
	if !spec.InterlocutorClearance.SubsetOf(parent.InterlocutorClearance) {
		return nil, m.recordFaultLocked(parent, ReasonPerm)
	}
	// I3: net => C_child == empty, and C_child <= clearance_child.
	if spec.Net && !cChild.IsEmpty() {
		return nil, m.recordFaultLocked(parent, ReasonPerm)
	}
	if !cChild.SubsetOf(spec.InterlocutorClearance) {
		return nil, m.recordFaultLocked(parent, ReasonPerm)
	}
	// I12: mounts must attenuate parent's mounts (except child's own fresh home segment
	// whose compartment <= parent.Compartment and owner matches).
	mounts := make(map[int64]Perm, len(spec.Mounts))
	for sid, perm := range spec.Mounts {
		seg, exists := m.segments[sid]
		if !exists {
			return nil, m.recordFaultLocked(parent, ReasonNoMap)
		}
		if (perm&PermRead) != 0 && !seg.Compartment.SubsetOf(cChild) {
			return nil, m.recordFaultLocked(parent, ReasonNoMap)
		}
		if (perm&PermWrite) != 0 && sid != spec.HomeSegID {
			return nil, m.recordFaultLocked(parent, ReasonPerm)
		}
		if sid != spec.HomeSegID {
			pPerm, hasMount := parent.Mounts[sid]
			if !hasMount || (perm & ^pPerm) != 0 {
				return nil, m.recordFaultLocked(parent, ReasonPerm)
			}
		}
		mounts[sid] = perm
	}
	// I12 + H1: taint and screened state are shared across the holder's RootID tree.
	rootTaint := m.effectiveTaintLocked(parent)
	t0 := rootTaint
	if spec.Taint0 > t0 {
		t0 = 1
	}
	childScreened := m.effectiveScreenedLocked(parent) || spec.Screened
	// I12: ttl, budget, maxProjectedBits strictly <= parent.
	remTTL := parent.ExpiresAt.Sub(m.now())
	if remTTL <= 0 {
		return nil, m.recordFaultLocked(parent, ReasonPerm)
	}
	ttl := spec.TTL
	if ttl <= 0 || ttl > remTTL {
		ttl = remTTL
	}
	budget := spec.Budget
	if budget <= 0 || budget > parent.Budget {
		budget = parent.Budget
	}
	maxBits := spec.MaxProjectedBits
	if maxBits <= 0 || (parent.MaxProjectedBits > 0 && maxBits > parent.MaxProjectedBits) {
		maxBits = parent.MaxProjectedBits
	}
	rootID := parent.RootID
	if rootID == 0 {
		rootID = parent.ID
	}
	m.nextCapID++
	child := &Capability{
		ID:                    m.nextCapID,
		RootID:                rootID,
		ParentID:              parent.ID,
		Mounts:                mounts,
		HomeSegID:             spec.HomeSegID,
		Compartment:           cChild,
		Net:                   spec.Net,
		Taint0:                t0,
		Taint:                 t0,
		Screened:              childScreened,
		MaxProjectedBits:      maxBits,
		ExpiresAt:             m.now().Add(ttl),
		Budget:                budget,
		BoundKeyID:            spec.BoundKeyID,
		InterlocutorClearance: spec.InterlocutorClearance,
		DenyRawTainted:        parent.DenyRawTainted || spec.DenyRawTainted,
		DenyScreenedPull:      parent.DenyScreenedPull || spec.DenyScreenedPull,
	}
	m.caps[child.ID] = child
	m.capChildren[parent.ID] = append(m.capChildren[parent.ID], child.ID)
	return cloneCap(child), nil
}

// Read executes tier-independent retrieval (I1, I5, I9) and records buffered read receipts.
func (m *Monitor) Read(capID int64, req ReadRequest) (*ReadResponse, *OpError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.activeCapLocked(capID)
	if err != nil {
		return nil, err
	}
	if m.pendingStale[capID] {
		return nil, &OpError{Behavior: BehaviorStale, Code: ReasonStale}
	}

	targetSegs := req.SegmentIDs
	if len(targetSegs) == 0 {
		for sid, perm := range c.Mounts {
			if (perm & PermRead) != 0 {
				targetSegs = append(targetSegs, sid)
			}
		}
		slices.Sort(targetSegs)
	} else {
		// I1: every explicitly requested segment must be mounted with PermRead AND C(s) <= C_cap.
		for _, sid := range targetSegs {
			seg, ok := m.segments[sid]
			perm, mounted := c.Mounts[sid]
			if !ok || !mounted || (perm&PermRead) == 0 || !seg.Compartment.SubsetOf(c.Compartment) {
				return nil, m.recordFaultLocked(c, ReasonNoMap)
			}
		}
	}

	segAllowed := make(map[int64]bool, len(targetSegs))
	for _, sid := range targetSegs {
		seg, ok := m.segments[sid]
		perm, mounted := c.Mounts[sid]
		if ok && mounted && (perm&PermRead) != 0 && seg.Compartment.SubsetOf(c.Compartment) {
			segAllowed[sid] = true
		}
	}

	limit := req.Limit
	if limit <= 0 {
		limit = 20
	}
	q := strings.ToLower(strings.TrimSpace(req.Query))

	// I9 (Tier Independence): each tier is computed solely from entries at its own grade/taint.
	// H7: DenyScreenedPull blocks full screened reads even if tree is screened or cap is tainted.
	readerCanSeeScreened := (m.effectiveScreenedLocked(c) || m.effectiveTaintLocked(c) == 1) && !c.DenyScreenedPull
	resp := &ReadResponse{}
	var dirList, verList, cleanList, screenedList, taintList []*Entry
	for _, e := range m.entries {
		if !segAllowed[e.SegmentID] {
			continue
		}
		if e.Held || e.Revoked || e.SupersededBy != 0 {
			continue
		}
		// I7: derived entries are valid iff all anchored parents remain valid.
		if e.Kind == KindDerived && !m.derivedValidLocked(e) {
			continue
		}
		// I10: directives are loaded strictly by scope (never displaced by query text).
		if e.Grade == GradeEndorsed && e.Kind == KindDirective {
			if scope, ok := m.endorsedHashes[e.ContentSHA256]; ok && e.Compartment.SubsetOf(scope) {
				dirList = append(dirList, e)
			}
			continue
		}
		// M3: never apply query filtering to redacted tiers (eliminates keyword oracle).
		switch {
		case e.Grade == GradeVerified:
			if q == "" || matchesQuery(e, q) {
				verList = append(verList, e)
			}
		case e.Grade == GradeUntrusted && e.Taint == 0 && !e.Screened:
			if q == "" || matchesQuery(e, q) {
				cleanList = append(cleanList, e)
			}
		case e.Grade == GradeUntrusted && e.Taint == 0 && e.Screened:
			if !readerCanSeeScreened || q == "" || matchesQuery(e, q) {
				screenedList = append(screenedList, e)
			}
		case e.Grade == GradeUntrusted && e.Taint == 1:
			taintList = append(taintList, e)
		}
	}

	sortEntriesDeterministic(dirList)
	sortEntriesDeterministic(verList)
	sortEntriesDeterministic(cleanList)
	sortEntriesDeterministic(screenedList)
	sortEntriesDeterministic(taintList)

	for _, e := range dirList {
		resp.Directives = append(resp.Directives, m.toReadHitLocked(c.ID, e, false))
	}
	for i, e := range verList {
		if i >= limit {
			break
		}
		resp.Verified = append(resp.Verified, m.toReadHitLocked(c.ID, e, false))
	}
	for i, e := range cleanList {
		if i >= limit {
			break
		}
		resp.CleanNotes = append(resp.CleanNotes, m.toReadHitLocked(c.ID, e, false))
	}
	// Screened hypothesis shelf: clean or DenyScreenedPull readers receive redacted stubs only
	// (formal noninterference); eligible readers at >= taint=s receive full screened notes.
	for i, e := range screenedList {
		if i >= limit {
			break
		}
		resp.ScreenedNotes = append(resp.ScreenedNotes, m.toReadHitLocked(c.ID, e, !readerCanSeeScreened))
	}
	// I5: tainted untrusted entries return headers only by default (does not flip caller taint).
	for i, e := range taintList {
		if i >= limit {
			break
		}
		resp.TaintedHeaders = append(resp.TaintedHeaders, m.toReadHitLocked(c.ID, e, true))
	}
	return resp, nil
}

// Get fetches one entry by ID. Requesting raw=true on an untrusted tainted entry
// flips the caller's session taint monotonically to 1 (I1, I5).
// Requesting raw=true on an untrusted screened entry transitions a clean caller
// into taint=s (Screened=true across the RootID tree without setting Taint=1).
func (m *Monitor) Get(capID, entryID int64, raw bool) (*ReadHit, *OpError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.activeCapLocked(capID)
	if err != nil {
		return nil, err
	}
	if m.pendingStale[capID] {
		return nil, &OpError{Behavior: BehaviorStale, Code: ReasonStale}
	}
	e, ok := m.entries[entryID]
	if !ok {
		return nil, m.recordFaultLocked(c, ReasonNoMap)
	}
	seg := m.segments[e.SegmentID]
	perm, mounted := c.Mounts[e.SegmentID]
	// I1: unauthorized or out-of-compartment returns identical ENOMAP.
	if seg == nil || !mounted || (perm&PermRead) == 0 || !seg.Compartment.SubsetOf(c.Compartment) {
		return nil, m.recordFaultLocked(c, ReasonNoMap)
	}
	if e.Held || e.Revoked {
		return nil, m.recordFaultLocked(c, ReasonNoMap)
	}
	headerOnly := false
	if e.Grade == GradeUntrusted && e.Taint == 1 {
		if raw {
			if c.DenyRawTainted {
				return nil, m.recordFaultLocked(c, ReasonPerm)
			}
			// I5 + H1: reading untrusted tainted body flips taint across the holder's RootID tree.
			m.taintTreeLocked(c)
		} else {
			headerOnly = true
		}
	} else if e.Grade == GradeUntrusted && e.Screened {
		readerCanSeeScreened := (m.effectiveScreenedLocked(c) || m.effectiveTaintLocked(c) == 1) && !c.DenyScreenedPull
		if !readerCanSeeScreened {
			if raw {
				if c.DenyScreenedPull {
					return nil, m.recordFaultLocked(c, ReasonPerm)
				}
				m.screenTreeLocked(c)
			} else {
				headerOnly = true
			}
		}
	}
	hit := m.toReadHitLocked(c.ID, e, headerOnly)
	return &hit, nil
}

// PullScreened executes a pull-based hypothesis read on an entry.
// Reading an untrusted tainted or screened entry transitions the entire RootID
// capability holder tree to Screened=true (taint=s) WITHOUT setting Taint=1,
// unless DenyScreenedPull is enforced on the capability.
// Clean, verified, and endorsed entries are returned normally without setting Screened.
func (m *Monitor) PullScreened(capID, entryID int64) (*ReadHit, *OpError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.activeCapLocked(capID)
	if err != nil {
		return nil, err
	}
	if m.pendingStale[capID] {
		return nil, &OpError{Behavior: BehaviorStale, Code: ReasonStale}
	}
	e, ok := m.entries[entryID]
	if !ok {
		return nil, m.recordFaultLocked(c, ReasonNoMap)
	}
	seg := m.segments[e.SegmentID]
	perm, mounted := c.Mounts[e.SegmentID]
	if seg == nil || !mounted || (perm&PermRead) == 0 || !seg.Compartment.SubsetOf(c.Compartment) {
		return nil, m.recordFaultLocked(c, ReasonNoMap)
	}
	if e.Held || e.Revoked {
		return nil, m.recordFaultLocked(c, ReasonNoMap)
	}
	pulledScreened := false
	if e.Grade == GradeUntrusted && (e.Taint == 1 || e.Screened) {
		if c.DenyScreenedPull || (e.Taint == 1 && c.DenyRawTainted) {
			return nil, m.recordFaultLocked(c, ReasonPerm)
		}
		m.screenTreeLocked(c)
		pulledScreened = true
	}
	hit := m.toReadHitLocked(c.ID, e, false)
	if pulledScreened {
		hit.Screened = true
	}
	return &hit, nil
}

// ProjectClosedType allows reading a pre-declared closed-type projection of a
// tainted entry up to the FIDES bounded-capacity threshold B (I5).
// Exceeding B bits (or requesting an open type with domainSize <= 0) flips taint to 1.
func (m *Monitor) ProjectClosedType(capID, entryID int64, domainSize int) (tainted bool, err *OpError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.activeCapLocked(capID)
	if err != nil {
		return false, err
	}
	if m.pendingStale[capID] {
		return false, &OpError{Behavior: BehaviorStale, Code: ReasonStale}
	}
	e, ok := m.entries[entryID]
	if !ok {
		return false, m.recordFaultLocked(c, ReasonNoMap)
	}
	seg := m.segments[e.SegmentID]
	perm, mounted := c.Mounts[e.SegmentID]
	if seg == nil || !mounted || (perm&PermRead) == 0 || !seg.Compartment.SubsetOf(c.Compartment) {
		return false, m.recordFaultLocked(c, ReasonNoMap)
	}
	if e.Grade == GradeUntrusted && (e.Taint == 1 || e.Screened) {
		if domainSize < 2 {
			// Open-ended type (e.g. arbitrary string) immediately flips holder taint to 1.
			m.taintTreeLocked(c)
			return true, nil
		}
		bits := math.Log2(float64(domainSize))
		// H1: charge FIDES projection budget against the holder's root capability
		// so forking N children cannot multiply the bit budget.
		root := m.rootCapLocked(c)
		root.ProjectedBits += bits
		c.ProjectedBits = root.ProjectedBits
		if root.ProjectedBits > root.MaxProjectedBits {
			m.taintTreeLocked(c)
		}
	}
	return m.effectiveTaintLocked(c) == 1, nil
}

// Write appends an untrusted entry to cap.HomeSegID (I2, I4, I5, I7).
// Writes never fail for confidentiality; grade is always GradeUntrusted.
func (m *Monitor) Write(capID int64, req WriteRequest) (*Entry, *OpError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.activeCapLocked(capID)
	if err != nil {
		return nil, err
	}
	if m.pendingStale[capID] {
		return nil, &OpError{Behavior: BehaviorStale, Code: ReasonStale}
	}
	home := m.segments[c.HomeSegID]
	if home == nil || (c.Mounts[c.HomeSegID]&PermWrite) == 0 || home.Sealed {
		return nil, m.recordFaultLocked(c, ReasonPerm)
	}
	// I4: agents can only write Note or Derived (never Anchored or Directive).
	if req.Kind != KindNote && req.Kind != KindDerived {
		return nil, m.recordFaultLocked(c, ReasonPerm)
	}
	// I7: derived entries require non-empty anchored parents in the exact same compartment.
	var parents []int64
	if req.Kind == KindDerived {
		if len(req.Parents) == 0 {
			return nil, m.recordFaultLocked(c, ReasonInvalid)
		}
		for _, pid := range req.Parents {
			p, ok := m.entries[pid]
			if !ok || p.Kind != KindAnchored || !p.Compartment.Equal(home.Compartment) || p.Revoked || p.Held {
				return nil, m.recordFaultLocked(c, ReasonInvalid)
			}
			parents = append(parents, pid)
		}
	}
	held := HasDisallowedInvisibleUnicode(req.Title) || HasDisallowedInvisibleUnicode(req.Payload)
	effTaint := m.effectiveTaintLocked(c)
	effScreened := effTaint == 0 && m.effectiveScreenedLocked(c)
	newID := m.allocEntryIDLocked(home.ID)
	e := &Entry{
		ID:            newID,
		Version:       1,
		SegmentID:     home.ID,
		Compartment:   home.Compartment,
		Kind:          req.Kind,
		Grade:         GradeUntrusted, // I4: all model prose & derived entries are untrusted
		Taint:         effTaint,       // I5 + H1: write inherits holder root taint
		Screened:      effScreened,    // taint=s: screened session writes land on screened shelf
		Held:          held,
		Title:         req.Title,
		Payload:       req.Payload,
		Tags:          cloneTags(req.Tags),
		ContentSHA256: EntryContentHash(home.Compartment, req.Kind, req.Title, req.Payload, SlotKey{}, parents),
		WriterCapID:   c.ID,
		Parents:       parents,
		CreatedAt:     m.now(),
	}
	m.entries[e.ID] = e
	if held {
		_ = m.recordFaultLocked(c, ReasonUnicodeHeld)
	}
	return cloneEntry(e), nil
}

// Supersede atomically replaces an entry enforcing I6:
// C(n)==C(o) && grade(n)>=grade(o) && taint(n)<=taint(o) && kind(n)!=derived && version(o)==expected.
func (m *Monitor) Supersede(capID int64, req SupersedeRequest) (*Entry, *OpError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.activeCapLocked(capID)
	if err != nil {
		return nil, err
	}
	if m.pendingStale[capID] {
		return nil, &OpError{Behavior: BehaviorStale, Code: ReasonStale}
	}
	home := m.segments[c.HomeSegID]
	if home == nil || (c.Mounts[c.HomeSegID]&PermWrite) == 0 || home.Sealed {
		return nil, m.recordFaultLocked(c, ReasonPerm)
	}
	old, ok := m.entries[req.OldEntryID]
	if !ok {
		return nil, m.recordFaultLocked(c, ReasonNoMap)
	}
	// I6: exact same compartment.
	if !old.Compartment.Equal(home.Compartment) || old.SegmentID != home.ID {
		return nil, m.recordFaultLocked(c, ReasonPerm)
	}
	// I6: mandatory CAS on version.
	if old.SupersededBy != 0 || old.Revoked || old.Version != req.ExpectedVersion {
		return nil, &OpError{Behavior: BehaviorStale, Code: ReasonCASConflict}
	}
	// I6: derived entries may never supersede; agents write GradeUntrusted only.
	if req.Write.Kind != KindNote {
		return nil, m.recordFaultLocked(c, ReasonPerm)
	}
	newGrade := GradeUntrusted
	newTaint := m.effectiveTaintLocked(c)
	newScreened := newTaint == 0 && m.effectiveScreenedLocked(c)
	// I6: grade(n) >= grade(o) && taintRank(n) <= taintRank(o)
	// where clean (0) < screened (1) < tainted (2).
	if newGrade < old.Grade || taintRank(newTaint, newScreened) > taintRank(old.Taint, old.Screened) {
		return nil, m.recordFaultLocked(c, ReasonPerm)
	}
	held := HasDisallowedInvisibleUnicode(req.Write.Title) || HasDisallowedInvisibleUnicode(req.Write.Payload)
	newID := m.allocEntryIDLocked(home.ID)
	ne := &Entry{
		ID:            newID,
		Version:       old.Version + 1,
		SegmentID:     home.ID,
		Compartment:   home.Compartment,
		Kind:          KindNote,
		Grade:         newGrade,
		Taint:         newTaint,
		Screened:      newScreened,
		Held:          held,
		Title:         req.Write.Title,
		Payload:       req.Write.Payload,
		Tags:          cloneTags(req.Write.Tags),
		ContentSHA256: EntryContentHash(home.Compartment, KindNote, req.Write.Title, req.Write.Payload, SlotKey{}, nil),
		WriterCapID:   c.ID,
		CreatedAt:     m.now(),
	}
	old.SupersededBy = ne.ID
	m.entries[ne.ID] = ne
	if held {
		_ = m.recordFaultLocked(c, ReasonUnicodeHeld)
	}
	return cloneEntry(ne), nil
}

// IngestVerifiedFact runs a fixed deterministic extractor on a protected
// human-gated repo ref (I4, I6, I8) with zero free-text prose.
func (m *Monitor) IngestVerifiedFact(targetSegID int64, repo, ref, commit, path, symbol, extractor, attester string) (*Entry, *OpError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	seg, ok := m.segments[targetSegID]
	if !ok || seg.Sealed {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonNoMap}
	}
	rp, ok := m.repos[repo]
	if !ok {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonPerm}
	}
	// I4 side conditions: protected ref, ancestor commit, allowlisted path, C(repo) <= C(e).
	if ref != rp.ProtectedRef || !rp.AncestorCommits[commit] {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonPerm}
	}
	if !pathAllowed(path, rp.AllowedPrefixes) {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonPerm}
	}
	if !rp.Compartment.SubsetOf(seg.Compartment) {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonPerm}
	}
	extFn, ok := m.extractors[extractor]
	if !ok {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonInvalid}
	}
	payload, blobHash, ok := extFn(repo, commit, path, symbol)
	if !ok {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonInvalid}
	}
	slot := SlotKey{Repo: repo, Path: path, Symbol: symbol}
	title := repo + ":" + path + "#" + symbol
	version := int64(1)
	newID := m.allocEntryIDLocked(seg.ID)
	if prevID, exists := m.slotIndex[slot]; exists {
		if prev, ok := m.entries[prevID]; ok && prev.Compartment.Equal(seg.Compartment) && !prev.Revoked {
			version = prev.Version + 1
			prev.SupersededBy = newID
		}
	}
	e := &Entry{
		ID:            newID,
		Version:       version,
		SegmentID:     seg.ID,
		Compartment:   seg.Compartment,
		Kind:          KindAnchored,
		Grade:         GradeVerified,
		Taint:         0,
		Title:         title,
		Payload:       payload,
		ContentSHA256: EntryContentHash(seg.Compartment, KindAnchored, title, payload, slot, nil),
		SlotKey:       slot,
		Warrant: &Warrant{
			Repo:       repo,
			Ref:        ref,
			Commit:     commit,
			Path:       path,
			Symbol:     symbol,
			Extractor:  extractor,
			BlobSHA256: blobHash,
			Attester:   attester,
		},
		CreatedAt: m.now(),
	}
	m.entries[e.ID] = e
	m.slotIndex[slot] = e.ID
	return cloneEntry(e), nil
}

// SignDirectiveRoot atomically installs a monotonic human-signed directive root (I10).
// Every directive must fit <= MaxDirectiveBytes, have C(directive) <= root.Scope,
// and match a leaf in root.MerkleRoot.
func (m *Monitor) SignDirectiveRoot(root SignedDirectiveRoot, targetSegID int64, directives []WriteRequest) ([]*Entry, *OpError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.humanKey == nil {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonPerm}
	}
	seg, ok := m.segments[targetSegID]
	if !ok {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonNoMap}
	}
	// I10: C(directive) <= C(scope).
	if !seg.Compartment.SubsetOf(root.Scope) {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonPerm}
	}
	// I10: monotonic sequence number defeats rollback and signature replay.
	scopeKey := root.Scope.CanonicalString()
	if prev, ok := m.directiveRoots[scopeKey]; ok && root.Seq <= prev.Seq {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonStale}
	}
	// Verify Merkle root and human signature over canonical digest.
	if ComputeMerkleRoot(root.LeafHashes) != root.MerkleRoot {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonInvalid}
	}
	digest := DirectiveRootDigest(&root)
	if !m.humanKey.Verify(digest, root.Signature) {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonPerm}
	}
	if len(directives) != len(root.LeafHashes) {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonInvalid}
	}
	for i, d := range directives {
		if len(d.Payload) > MaxDirectiveBytes {
			return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonInvalid}
		}
		if HasDisallowedInvisibleUnicode(d.Title) || HasDisallowedInvisibleUnicode(d.Payload) {
			return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonUnicodeHeld}
		}
		h := EntryContentHash(seg.Compartment, KindDirective, d.Title, d.Payload, SlotKey{}, nil)
		if h != root.LeafHashes[i] {
			return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonInvalid}
		}
	}

	// Retire previous directives in this exact scope.
	if prev, ok := m.directiveRoots[scopeKey]; ok {
		for _, oldHash := range prev.LeafHashes {
			delete(m.endorsedHashes, oldHash)
		}
		for _, e := range m.entries {
			if e.Kind == KindDirective && e.Grade == GradeEndorsed && e.Compartment.SubsetOf(root.Scope) {
				e.SupersededBy = -1
			}
		}
	}

	rootCopy := root
	rootCopy.LeafHashes = append([][32]byte(nil), root.LeafHashes...)
	m.directiveRoots[scopeKey] = &rootCopy

	created := make([]*Entry, 0, len(directives))
	for i, d := range directives {
		newID := m.allocEntryIDLocked(seg.ID)
		e := &Entry{
			ID:            newID,
			Version:       1,
			SegmentID:     seg.ID,
			Compartment:   seg.Compartment,
			Kind:          KindDirective,
			Grade:         GradeEndorsed,
			Taint:         0,
			Title:         d.Title,
			Payload:       d.Payload,
			Tags:          cloneTags(d.Tags),
			ContentSHA256: root.LeafHashes[i],
			CreatedAt:     m.now(),
		}
		m.entries[e.ID] = e
		m.endorsedHashes[e.ContentSHA256] = root.Scope
		created = append(created, cloneEntry(e))
	}
	return created, nil
}

// SignShare executes an explicit human-signed confidentiality downgrade (I11).
// Maximum 2 KiB, exact signed bytes, zero model redaction.
func (m *Monitor) SignShare(share SignedShare, targetSegID int64, title string) (*Entry, *OpError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.humanKey == nil {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonPerm}
	}
	if len(share.Bytes) == 0 || len(share.Bytes) > MaxShareBytes {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonInvalid}
	}
	seg, ok := m.segments[targetSegID]
	if !ok || seg.Sealed || !seg.Compartment.Equal(share.To) {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonPerm}
	}
	digest := ShareDigest(&share)
	if !m.humanKey.Verify(digest, share.Signature) {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonPerm}
	}
	payload := string(share.Bytes)
	held := HasDisallowedInvisibleUnicode(title) || HasDisallowedInvisibleUnicode(payload)
	entryTaint := share.RequesterTaint
	if share.ClearTaint {
		entryTaint = 0
	}
	newID := m.allocEntryIDLocked(seg.ID)
	e := &Entry{
		ID:            newID,
		Version:       1,
		SegmentID:     seg.ID,
		Compartment:   seg.Compartment,
		Kind:          KindNote,
		Grade:         GradeUntrusted,
		Taint:         entryTaint,
		Held:          held,
		Title:         title,
		Payload:       payload,
		ContentSHA256: EntryContentHash(seg.Compartment, KindNote, title, payload, SlotKey{}, nil),
		CreatedAt:     m.now(),
	}
	m.entries[e.ID] = e
	return cloneEntry(e), nil
}

// RevokeEntry tombstones an entry, computes untrusted-only blast-radius closure (I13),
// and queues deferred ESTALE shootdowns for all capabilities holding a read receipt.
func (m *Monitor) RevokeEntry(entryID int64) (*RevokeReport, *OpError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[entryID]
	if !ok {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonNoMap}
	}
	e.Revoked = true
	if e.Grade == GradeEndorsed {
		delete(m.endorsedHashes, e.ContentSHA256)
	}
	return m.buildRevokeReportLocked(nil, []int64{entryID}), nil
}

// RevokeCap revokes a capability and its entire descendant subtree (I12, I13),
// tombstoning untrusted entries written by that subtree while treating verified
// and endorsed entries as firewalls.
func (m *Monitor) RevokeCap(capID int64) (*RevokeReport, *OpError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.caps[capID]; !ok {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonNoMap}
	}
	// BFS subtree in capability forest (I12).
	queue := []int64{capID}
	revokedCaps := make([]int64, 0, 4)
	revokedCapSet := make(map[int64]bool)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if revokedCapSet[cur] {
			continue
		}
		revokedCapSet[cur] = true
		revokedCaps = append(revokedCaps, cur)
		if c, ok := m.caps[cur]; ok {
			c.Revoked = true
		}
		queue = append(queue, m.capChildren[cur]...)
	}
	slices.Sort(revokedCaps)

	// I13: only untrusted entries written by revoked caps are tombstoned;
	// verified and endorsed entries are writer-independent firewalls.
	var revokedEntries []int64
	for _, e := range m.entries {
		if revokedCapSet[e.WriterCapID] && e.Grade == GradeUntrusted {
			e.Revoked = true
			revokedEntries = append(revokedEntries, e.ID)
		}
	}
	slices.Sort(revokedEntries)
	return m.buildRevokeReportLocked(revokedCaps, revokedEntries), nil
}

// AuditFaults returns compartmentalized fault views enforcing I14:
// observers see full fixed-template fault records for C(fault) <= C(observer),
// and at most ONE fixed "suspended" event per capability from higher/incomparable compartments.
func (m *Monitor) AuditFaults(observerCapID int64) ([]FaultRecord, *OpError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	obs, err := m.activeCapLocked(observerCapID)
	if err != nil {
		return nil, err
	}
	out := make([]FaultRecord, 0, len(m.faults))
	seenCrossSuspend := make(map[int64]bool)
	for _, f := range m.faults {
		if f.Compartment.SubsetOf(obs.Compartment) {
			rec := f
			// Observer-local sequence number eliminates cross-compartment sequence-gap covert channels.
			rec.Seq = int64(len(out) + 1)
			out = append(out, rec)
			continue
		}
		// I14 + M2: lower/incomparable observers get at most one fixed suspended event
		// per capability, with CapID omitted so fork-and-suspend cannot encode bits.
		if f.Suspended && !seenCrossSuspend[f.CapID] {
			seenCrossSuspend[f.CapID] = true
			out = append(out, FaultRecord{
				Seq:         int64(len(out) + 1),
				CapID:       0,
				Compartment: PublicCompartment(),
				Code:        ReasonBudget,
				Suspended:   true,
			})
		}
	}
	return out, nil
}

func (m *Monitor) allocEntryIDLocked(segID int64) int64 {
	m.segNextSeq[segID]++
	return (segID << 32) | m.segNextSeq[segID]
}

// CapabilityState returns a snapshot of a capability for testing and dashboards.
func (m *Monitor) CapabilityState(capID int64) (*Capability, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.caps[capID]
	if !ok {
		return nil, false
	}
	return cloneCap(c), true
}

// IsCurrent evaluates I8: current(e) <=> blob(head(ref), path) == blob(c, path).
func (m *Monitor) IsCurrent(entryID int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[entryID]
	if !ok {
		return false
	}
	return m.isCurrentLocked(e)
}

func (m *Monitor) isCurrentLocked(e *Entry) bool {
	if e.Revoked || e.SupersededBy != 0 {
		return false
	}
	if e.Kind == KindAnchored && e.Warrant != nil {
		rp, ok := m.repos[e.Warrant.Repo]
		if !ok {
			return false
		}
		headBlob, ok := rp.HeadBlobs[e.Warrant.Path]
		return ok && headBlob == e.Warrant.BlobSHA256
	}
	if e.Kind == KindDerived {
		return m.derivedValidLocked(e)
	}
	return true
}

func (m *Monitor) derivedValidLocked(e *Entry) bool {
	if len(e.Parents) == 0 {
		return false
	}
	for _, pid := range e.Parents {
		p, ok := m.entries[pid]
		if !ok || p.Kind != KindAnchored || !m.isCurrentLocked(p) {
			return false
		}
	}
	return true
}

func (m *Monitor) activeCapLocked(capID int64) (*Capability, *OpError) {
	c, ok := m.caps[capID]
	if !ok || c.Revoked {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonPerm}
	}
	if c.Suspended {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonBudget}
	}
	if m.now().After(c.ExpiresAt) {
		return nil, &OpError{Behavior: BehaviorDenied, Code: ReasonPerm}
	}
	return c, nil
}

// recordFaultLocked records a fixed-template fault against ONLY the offending capability
// (I12: child faults never consume parent budget; I14: zero caller bytes).
func (m *Monitor) recordFaultLocked(c *Capability, code ReasonCode) *OpError {
	c.FaultsUsed++
	suspended := false
	if c.FaultsUsed >= c.Budget {
		c.Suspended = true
		suspended = true
		m.suspendedNotice[c.ID] = true
	}
	m.nextFaultSeq++
	m.faults = append(m.faults, FaultRecord{
		Seq:         m.nextFaultSeq,
		CapID:       c.ID,
		Compartment: c.Compartment,
		Code:        code,
		Suspended:   suspended,
		Timestamp:   m.now(),
	})
	if suspended {
		return &OpError{Behavior: BehaviorDenied, Code: ReasonBudget}
	}
	return &OpError{Behavior: BehaviorDenied, Code: code}
}

func (m *Monitor) toReadHitLocked(capID int64, e *Entry, headerOnly bool) ReadHit {
	// Record buffered deduplicated read receipt (per capID, entryID, hour).
	if m.receipts[capID] == nil {
		m.receipts[capID] = make(map[int64]ReadReceipt)
	}
	m.receipts[capID][e.ID] = ReadReceipt{
		CapID:      capID,
		EntryID:    e.ID,
		Version:    e.Version,
		HourBucket: m.now().Unix() / 3600,
	}
	title := e.Title
	body := e.Payload
	var tags []string
	contentHash := e.ContentSHA256
	if headerOnly {
		// M3: never pass untrusted tainted/screened titles, tags, or hashes to redacted readers.
		if e.Taint == 1 {
			title = "[tainted]"
		} else {
			title = "[screened]"
		}
		body = ""
		contentHash = [32]byte{}
	} else {
		tags = cloneTags(e.Tags)
	}
	return ReadHit{
		EntryID:     e.ID,
		Version:     e.Version,
		SegmentID:   e.SegmentID,
		Compartment: e.Compartment,
		Kind:        e.Kind,
		Grade:       e.Grade,
		Taint:       e.Taint,
		Screened:    e.Screened,
		Title:       title,
		Body:        body,
		Tags:        tags,
		HeaderOnly:  headerOnly,
		Current:     m.isCurrentLocked(e),
		ContentHash: contentHash,
	}
}

func taintRank(taint uint8, screened bool) uint8 {
	if taint != 0 {
		return 2
	}
	if screened {
		return 1
	}
	return 0
}

func (m *Monitor) rootCapLocked(c *Capability) *Capability {
	if c.RootID != 0 {
		if r, ok := m.caps[c.RootID]; ok {
			return r
		}
	}
	return c
}

func (m *Monitor) effectiveTaintLocked(c *Capability) uint8 {
	if c.Taint == 1 {
		return 1
	}
	if r := m.rootCapLocked(c); r != nil && r.Taint == 1 {
		return 1
	}
	return 0
}

func (m *Monitor) effectiveScreenedLocked(c *Capability) bool {
	if c.Screened {
		return true
	}
	if r := m.rootCapLocked(c); r != nil && r.Screened {
		return true
	}
	return false
}

func (m *Monitor) taintTreeLocked(c *Capability) {
	c.Taint = 1
	rootID := c.RootID
	if rootID == 0 {
		rootID = c.ID
	}
	for _, other := range m.caps {
		if other.ID == rootID || other.RootID == rootID {
			other.Taint = 1
		}
	}
}

func (m *Monitor) screenTreeLocked(c *Capability) {
	c.Screened = true
	rootID := c.RootID
	if rootID == 0 {
		rootID = c.ID
	}
	for _, other := range m.caps {
		if other.ID == rootID || other.RootID == rootID {
			other.Screened = true
		}
	}
}

func (m *Monitor) buildRevokeReportLocked(revokedCaps, revokedEntries []int64) *RevokeReport {
	now := m.now()
	notifiedSet := make(map[int64]bool)
	// M7 parity with server revoke: notify active readers of directly revoked entries only.
	for _, eid := range revokedEntries {
		for capID, rmap := range m.receipts {
			if _, read := rmap[eid]; !read {
				continue
			}
			c, ok := m.caps[capID]
			if !ok || c.Revoked || now.After(c.ExpiresAt) {
				continue
			}
			notifiedSet[capID] = true
			m.pendingStale[capID] = true
		}
	}
	notified := make([]int64, 0, len(notifiedSet))
	for cid := range notifiedSet {
		notified = append(notified, cid)
	}
	slices.Sort(notified)

	// I13 + M7: BFS reports downstream untrusted entries written at or after the
	// reader's receipt hour bucket (or derived from a frontier entry), without
	// cascading ESTALE across unrelated unrevoked hops.
	seen := make(map[int64]bool, len(revokedEntries))
	for _, id := range revokedEntries {
		seen[id] = true
	}
	var downstream []int64
	for frontier := revokedEntries; len(frontier) > 0; {
		var next []int64
		for _, id := range frontier {
			// Readers who hold a receipt for id, keyed by earliest receipt hour bucket.
			readerBucket := make(map[int64]int64)
			for capID, rmap := range m.receipts {
				if r, read := rmap[id]; read {
					if prev, ok := readerBucket[capID]; !ok || r.HourBucket < prev {
						readerBucket[capID] = r.HourBucket
					}
				}
			}
			for _, e := range m.entries {
				if seen[e.ID] || e.Grade != GradeUntrusted || e.Revoked {
					continue
				}
				matched := false
				if bucket, ok := readerBucket[e.WriterCapID]; ok && e.CreatedAt.Unix() >= bucket*3600 {
					matched = true
				}
				if !matched && e.Kind == KindDerived && slices.Contains(e.Parents, id) {
					matched = true
				}
				if matched {
					seen[e.ID] = true
					next = append(next, e.ID)
				}
			}
		}
		downstream = append(downstream, next...)
		frontier = next
	}
	slices.Sort(downstream)
	return &RevokeReport{
		RevokedCaps:      revokedCaps,
		RevokedEntries:   revokedEntries,
		DownstreamReport: downstream,
		NotifiedReaders:  notified,
	}
}

func matchesQuery(e *Entry, q string) bool {
	return strings.Contains(strings.ToLower(e.Title), q) ||
		strings.Contains(strings.ToLower(e.Payload), q)
}

func sortEntriesDeterministic(list []*Entry) {
	slices.SortFunc(list, func(a, b *Entry) int {
		if a.ID > b.ID {
			return -1
		}
		if a.ID < b.ID {
			return 1
		}
		return 0
	})
}

func pathAllowed(path string, prefixes []string) bool {
	clean := strings.TrimPrefix(path, "./")
	if strings.Contains(clean, "..") {
		return false
	}
	for _, p := range prefixes {
		if strings.HasPrefix(clean, p) {
			return true
		}
	}
	return false
}

func cloneSegment(s *Segment) *Segment {
	cp := *s
	return &cp
}

func cloneCap(c *Capability) *Capability {
	cp := *c
	cp.Mounts = make(map[int64]Perm, len(c.Mounts))
	for k, v := range c.Mounts {
		cp.Mounts[k] = v
	}
	return &cp
}

func cloneTags(tags []string) []string {
	if len(tags) == 0 {
		return nil
	}
	return append([]string(nil), tags...)
}

func cloneEntry(e *Entry) *Entry {
	cp := *e
	cp.Tags = cloneTags(e.Tags)
	cp.Parents = append([]int64(nil), e.Parents...)
	if e.Warrant != nil {
		w := *e.Warrant
		cp.Warrant = &w
	}
	return &cp
}
