// Package refmon implements the Formalism v3 Reference Monitor for SlateKB
// (invariants I1-I14, 6-verb minimal API, Boolean subset compartment lattice,
// canonical hashing, Merkle proofs, and bounded-capacity taint tracking).
package refmon

import (
	"slices"
	"strings"
	"time"
)

// Compartment is a subset of compartment tags forming a Boolean lattice
// (ordered by subset inclusion, join is union, bottom is the empty set).
type Compartment struct {
	tags []string
}

// PublicCompartment returns the bottom element (empty tag set).
func PublicCompartment() Compartment {
	return Compartment{}
}

// NewCompartment constructs a canonical deduplicated sorted Compartment.
// Invalid tags (empty or outside [a-z0-9_-]) are ignored.
func NewCompartment(raw ...string) Compartment {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		t := strings.ToLower(strings.TrimSpace(r))
		if !isValidTag(t) {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	slices.Sort(out)
	return Compartment{tags: out}
}

func isValidTag(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

// Tags returns a copy of the sorted compartment tags.
func (c Compartment) Tags() []string {
	out := make([]string, len(c.tags))
	copy(out, c.tags)
	return out
}

// IsEmpty reports whether c is the bottom (public) compartment.
func (c Compartment) IsEmpty() bool { return len(c.tags) == 0 }

// SubsetOf reports whether c is a subset of other (c <= other).
func (c Compartment) SubsetOf(other Compartment) bool {
	i, j := 0, 0
	for i < len(c.tags) && j < len(other.tags) {
		if c.tags[i] == other.tags[j] {
			i++
			j++
		} else if c.tags[i] > other.tags[j] {
			j++
		} else {
			return false
		}
	}
	return i == len(c.tags)
}

// Equal reports whether c and other have identical tag sets.
func (c Compartment) Equal(other Compartment) bool {
	return slices.Equal(c.tags, other.tags)
}

// Union returns the lattice join c U other.
func (c Compartment) Union(other Compartment) Compartment {
	all := make([]string, 0, len(c.tags)+len(other.tags))
	all = append(all, c.tags...)
	all = append(all, other.tags...)
	return NewCompartment(all...)
}

// CanonicalString returns a deterministic string representation of c.
func (c Compartment) CanonicalString() string {
	return strings.Join(c.tags, ",")
}

// Grade is the verifiable evidence grade of an object (never mutated by agents).
type Grade uint8

const (
	GradeUntrusted Grade = 0
	GradeVerified  Grade = 1
	GradeEndorsed  Grade = 2
)

func (g Grade) String() string {
	switch g {
	case GradeUntrusted:
		return "untrusted"
	case GradeVerified:
		return "verified"
	case GradeEndorsed:
		return "endorsed"
	default:
		return "unknown"
	}
}

// Kind classifies how an entry was produced and what structural constraints apply.
type Kind uint8

const (
	KindNote      Kind = 0
	KindAnchored  Kind = 1
	KindDerived   Kind = 2
	KindDirective Kind = 3
)

func (k Kind) String() string {
	switch k {
	case KindNote:
		return "note"
	case KindAnchored:
		return "anchored"
	case KindDerived:
		return "derived"
	case KindDirective:
		return "directive"
	default:
		return "unknown"
	}
}

// Perm is the permission bitmask on a mounted segment.
type Perm uint8

const (
	PermRead  Perm = 1 << 0
	PermWrite Perm = 1 << 1
)

// ErrorBehavior is the minimal 2-outcome error surface exposed to agents.
type ErrorBehavior uint8

const (
	BehaviorOK     ErrorBehavior = 0
	BehaviorStale  ErrorBehavior = 1 // ESTALE: re-read and retry
	BehaviorDenied ErrorBehavior = 2 // EDENIED: do not retry
)

// ReasonCode is the fixed-template human/audit reason enum (zero caller bytes).
type ReasonCode string

const (
	ReasonNone            ReasonCode = ""
	ReasonPerm            ReasonCode = "EPERM"
	ReasonNoMap           ReasonCode = "ENOMAP"
	ReasonConfShareNeeded ReasonCode = "ECONF_SHARE_NEEDED"
	ReasonCASConflict     ReasonCode = "ECAS_CONFLICT"
	ReasonUnicodeHeld     ReasonCode = "EUNICODE_HELD"
	ReasonStale           ReasonCode = "ESTALE"
	ReasonBudget          ReasonCode = "EBUDGET"
	ReasonInvalid         ReasonCode = "EINVALID"
)

// OpError is a structured monitor error exposing only Behavior + fixed ReasonCode.
type OpError struct {
	Behavior ErrorBehavior
	Code     ReasonCode
}

func (e *OpError) Error() string {
	if e.Behavior == BehaviorStale {
		return "ESTALE:" + string(e.Code)
	}
	return "EDENIED:" + string(e.Code)
}

// SlotKey uniquely identifies an extractor-owned anchored fact slot.
type SlotKey struct {
	Repo   string
	Path   string
	Symbol string
}

func (s SlotKey) IsZero() bool {
	return s.Repo == "" && s.Path == "" && s.Symbol == ""
}

// Segment is a named compartment-labelled collection of entries.
type Segment struct {
	ID          int64
	Name        string
	Compartment Compartment
	OwnerID     int64
	Sealed      bool
}

// Warrant binds a verified anchored entry to a protected human-gated repository ref.
type Warrant struct {
	Repo       string
	Ref        string
	Commit     string
	Path       string
	Symbol     string
	Extractor  string
	BlobSHA256 [32]byte
	Attester   string // "monitor" or CI OIDC issuer+subject
}

// TaintLevel maps (taint, screened) onto the three-level monotone session state:
// "clean" (taint=0, !screened) < "screened" (taint=0, screened) < "tainted" (taint=1).
func TaintLevel(taint uint8, screened bool) string {
	if taint != 0 {
		return "tainted"
	}
	if screened {
		return "screened"
	}
	return "clean"
}

// Entry is an immutable object stored in a segment.
type Entry struct {
	ID            int64
	Version       int64
	SegmentID     int64
	Compartment   Compartment // always equals Segment.Compartment
	Kind          Kind
	Grade         Grade
	Taint         uint8 // 0 = clean owner-rooted, 1 = external/tainted
	Screened      bool  // true = written by or pulled into a screened (taint=s) session
	Held          bool  // visibility flag (Unicode allowlist violation or hold)
	Title         string
	Payload       string
	Tags          []string
	ContentSHA256 [32]byte
	WriterCapID   int64
	Parents       []int64 // non-empty anchored same-compartment FKs for KindDerived
	SlotKey       SlotKey
	Warrant       *Warrant
	SupersededBy  int64
	Revoked       bool
	CreatedAt     time.Time
}

// Capability is a node in the capability forest with static confidentiality
// C_cap = C(home) and monotone session taint state (Taint, Screened).
type Capability struct {
	ID                    int64
	RootID                int64 // root capability of holder tree (H1: shared taint & FIDES bit budget)
	ParentID              int64
	Mounts                map[int64]Perm
	HomeSegID             int64
	Compartment           Compartment // static: equals C(home)
	Net                   bool        // I3: Net => Compartment.IsEmpty()
	Taint0                uint8
	Taint                 uint8 // monotone 0 -> 1 (propagates across RootID tree)
	Screened              bool  // monotone false -> true (taint=s; propagates across RootID tree without setting Taint=1)
	ProjectedBits         float64
	MaxProjectedBits      float64 // FIDES bounded-capacity threshold B (charged on RootID)
	ExpiresAt             time.Time
	Budget                int
	FaultsUsed            int
	Suspended             bool
	Revoked               bool
	BoundKeyID            string
	InterlocutorClearance Compartment
	DenyRawTainted        bool
	DenyScreenedPull      bool
}

// ForkSpec specifies an attenuated child capability.
type ForkSpec struct {
	Mounts                map[int64]Perm
	HomeSegID             int64
	Net                   bool
	Taint0                uint8
	Screened              bool
	MaxProjectedBits      float64
	TTL                   time.Duration
	Budget                int
	BoundKeyID            string
	InterlocutorClearance Compartment
	DenyRawTainted        bool
	DenyScreenedPull      bool
}

// SignedDirectiveRoot is the monotonic human-signed instruction root (I10).
type SignedDirectiveRoot struct {
	Seq         uint64
	Scope       Compartment
	MerkleRoot  [32]byte
	LeafHashes  [][32]byte
	PinnedFiles map[string][32]byte // e.g. CLAUDE.md, AGENTS.md, mcp.lock
	Signature   []byte
}

// SignedShare is the sole confidentiality downgrader (I11): human WebAuthn
// signature over exact bytes <= 2 KiB, C_from, C_to, and requester taint.
// Setting ClearTaint=true uses a distinct canonical signing domain so a human
// can explicitly endorse clearing taint on the shared entry.
type SignedShare struct {
	Bytes          []byte
	From           Compartment
	To             Compartment
	RequesterTaint uint8
	ClearTaint     bool
	Signature      []byte
}

// FaultRecord is an append-only fixed-template fault entry (zero caller bytes, I14).
type FaultRecord struct {
	Seq         int64
	CapID       int64
	Compartment Compartment
	Code        ReasonCode
	Suspended   bool
	Timestamp   time.Time
}

// ReadReceipt tracks which entries a capability has read for deferred shootdown.
type ReadReceipt struct {
	CapID      int64
	EntryID    int64
	Version    int64
	HourBucket int64
}

// ReadHit is a single tier-ordered retrieval hit.
type ReadHit struct {
	EntryID     int64
	Version     int64
	SegmentID   int64
	Compartment Compartment
	Kind        Kind
	Grade       Grade
	Taint       uint8
	Screened    bool
	Title       string
	Body        string // empty when redacted (header only)
	Tags        []string
	HeaderOnly  bool
	Current     bool
	ContentHash [32]byte
}

// ReadResponse returns tier-independent hits (I9) grouped by tier.
type ReadResponse struct {
	Directives     []ReadHit
	Verified       []ReadHit
	CleanNotes     []ReadHit
	ScreenedNotes  []ReadHit
	TaintedHeaders []ReadHit
}

// RevokeReport summarizes bounded blast radius through untrusted entries only (I13).
type RevokeReport struct {
	RevokedCaps      []int64
	RevokedEntries   []int64
	DownstreamReport []int64 // untrusted entries only; verified/endorsed act as firewalls
	NotifiedReaders  []int64 // capabilities marked for ESTALE on next call
}
