package refmon

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"unicode"
)

const canonicalVersion byte = 0x01

// CanonicalWriter builds unambiguous length-prefixed binary encodings
// (preventing concatenation collisions such as "ab"+"c" == "a"+"bc").
type CanonicalWriter struct {
	buf []byte
}

// NewCanonicalWriter creates a CanonicalWriter with a domain tag and version byte.
func NewCanonicalWriter(domain string) *CanonicalWriter {
	w := &CanonicalWriter{buf: make([]byte, 0, 256)}
	w.buf = append(w.buf, canonicalVersion)
	w.WriteString(domain)
	return w
}

func (w *CanonicalWriter) WriteU8(v uint8) {
	w.buf = append(w.buf, v)
}

func (w *CanonicalWriter) WriteI64(v int64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(v))
	w.buf = append(w.buf, b[:]...)
}

func (w *CanonicalWriter) WriteU64(v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	w.buf = append(w.buf, b[:]...)
}

func (w *CanonicalWriter) WriteBytes(b []byte) {
	w.WriteU64(uint64(len(b)))
	w.buf = append(w.buf, b...)
}

func (w *CanonicalWriter) WriteString(s string) {
	w.WriteU64(uint64(len(s)))
	w.buf = append(w.buf, s...)
}

func (w *CanonicalWriter) WriteCompartment(c Compartment) {
	tags := c.Tags()
	w.WriteU64(uint64(len(tags)))
	for _, t := range tags {
		w.WriteString(t)
	}
}

func (w *CanonicalWriter) Bytes() []byte {
	out := make([]byte, len(w.buf))
	copy(out, w.buf)
	return out
}

func (w *CanonicalWriter) Sum256() [32]byte {
	return sha256.Sum256(w.buf)
}

// EntryContentHash computes the unambiguous canonical SHA-256 over an entry's
// immutable semantic fields.
func EntryContentHash(segCompartment Compartment, kind Kind, title, payload string, slot SlotKey, parents []int64) [32]byte {
	w := NewCanonicalWriter("slatekb.entry.v3")
	w.WriteCompartment(segCompartment)
	w.WriteU8(uint8(kind))
	w.WriteString(title)
	w.WriteString(payload)
	w.WriteString(slot.Repo)
	w.WriteString(slot.Path)
	w.WriteString(slot.Symbol)
	sortedParents := make([]int64, len(parents))
	copy(sortedParents, parents)
	slices.Sort(sortedParents)
	w.WriteU64(uint64(len(sortedParents)))
	for _, p := range sortedParents {
		w.WriteI64(p)
	}
	return w.Sum256()
}

// ComputeMerkleRoot computes an RFC 6962 style domain-separated SHA-256 Merkle root.
// An empty slice yields sha256("slatekb.merkle.empty.v3").
func ComputeMerkleRoot(leaves [][32]byte) [32]byte {
	if len(leaves) == 0 {
		return sha256.Sum256([]byte("slatekb.merkle.empty.v3"))
	}
	level := make([][32]byte, len(leaves))
	for i, lf := range leaves {
		var buf [33]byte
		buf[0] = 0x00
		copy(buf[1:], lf[:])
		level[i] = sha256.Sum256(buf[:])
	}
	for len(level) > 1 {
		next := make([][32]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 == len(level) {
				next = append(next, level[i])
				continue
			}
			var buf [65]byte
			buf[0] = 0x01
			copy(buf[1:33], level[i][:])
			copy(buf[33:65], level[i+1][:])
			next = append(next, sha256.Sum256(buf[:]))
		}
		level = next
	}
	return level[0]
}

// DirectiveRootDigest returns the canonical message digest signed by a human key
// for a SignedDirectiveRoot (I10). Binds monotonic seq, scope, merkle_root,
// and sorted pinned instruction file hashes.
func DirectiveRootDigest(r *SignedDirectiveRoot) [32]byte {
	w := NewCanonicalWriter("slatekb.directive_root.v3")
	w.WriteU64(r.Seq)
	w.WriteCompartment(r.Scope)
	w.WriteBytes(r.MerkleRoot[:])
	keys := make([]string, 0, len(r.PinnedFiles))
	for k := range r.PinnedFiles {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	w.WriteU64(uint64(len(keys)))
	for _, k := range keys {
		w.WriteString(k)
		h := r.PinnedFiles[k]
		w.WriteBytes(h[:])
	}
	return w.Sum256()
}

// ShareDigest returns the canonical message digest signed by a human key
// for a SignedShare confidentiality downgrade (I11).
// When ClearTaint is true, a distinct canonical domain ("slatekb.share.clear_taint.v3")
// is used so signatures over ClearTaint=false cannot be replayed as ClearTaint=true.
func ShareDigest(s *SignedShare) [32]byte {
	if s.ClearTaint {
		w := NewCanonicalWriter("slatekb.share.clear_taint.v3")
		w.WriteBytes(s.Bytes)
		w.WriteCompartment(s.From)
		w.WriteCompartment(s.To)
		w.WriteU8(s.RequesterTaint)
		w.WriteU8(1)
		return w.Sum256()
	}
	w := NewCanonicalWriter("slatekb.share.v3")
	w.WriteBytes(s.Bytes)
	w.WriteCompartment(s.From)
	w.WriteCompartment(s.To)
	w.WriteU8(s.RequesterTaint)
	return w.Sum256()
}

// HumanVerifier verifies human-presence signatures (WebAuthn P-256 or Ed25519).
type HumanVerifier interface {
	Verify(digest [32]byte, sig []byte) bool
}

// Ed25519Verifier verifies signatures against a pinned Ed25519 public key.
type Ed25519Verifier struct {
	PublicKey ed25519.PublicKey
}

func (v Ed25519Verifier) Verify(digest [32]byte, sig []byte) bool {
	if len(v.PublicKey) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(v.PublicKey, digest[:], sig)
}

// ECDSAP256Verifier verifies ASN.1 DER ECDSA P-256 signatures (WebAuthn ES256).
type ECDSAP256Verifier struct {
	PublicKey *ecdsa.PublicKey
}

func (v ECDSAP256Verifier) Verify(digest [32]byte, sig []byte) bool {
	if v.PublicKey == nil || len(sig) == 0 {
		return false
	}
	return ecdsa.VerifyASN1(v.PublicKey, digest[:], sig)
}

// HasDisallowedInvisibleUnicode implements an allowlist-based Unicode grammar
// check for hidden-instruction / steganographic smuggling.
//
// It flags Cf (Format), Co (Private Use), and Cn (Unassigned) code points,
// variation-selector byte smuggling (U+FE00..FE0E, U+E0100..E01EF), and
// line/paragraph separators (U+2028, U+2029), while ALLOWING:
//   - U+200D (ZWJ) and U+FE0F (emoji presentation) in emoji sequences
//   - U+200C (ZWNJ) between Arabic/Persian/Indic script letters
//   - U+200E / U+200F / U+061C adjacent to RTL (Arabic/Hebrew) letters
func HasDisallowedInvisibleUnicode(s string) bool {
	runes := []rune(s)
	for i, r := range runes {
		// Explicit dangerous controls outside standard ASCII whitespace.
		if r == 0x00AD || r == 0x034F || r == 0x115F || r == 0x1160 ||
			r == 0x180E || r == 0x2028 || r == 0x2029 || r == 0x3164 ||
			(r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2060 && r <= 0x206F) ||
			(r >= 0xFFF9 && r <= 0xFFFB) ||
			(r >= 0xE0000 && r <= 0xE007F) ||
			(r >= 0xE0100 && r <= 0xE01EF) ||
			(r >= 0xFE00 && r <= 0xFE0E) ||
			r == 0xFEFF {
			return true
		}
		// Allow ZWJ (U+200D) only when joining emoji/symbol runes or Arabic/Indic joiners.
		if r == 0x200D {
			if i == 0 || i+1 >= len(runes) {
				return true
			}
			prev, next := runes[i-1], runes[i+1]
			if (isEmojiLike(prev) && isEmojiLike(next)) || (isJoinerScript(prev) && isJoinerScript(next)) {
				continue
			}
			return true
		}
		// Allow ZWNJ (U+200C) only between Persian/Arabic/Indic script letters.
		if r == 0x200C {
			if i == 0 || i+1 >= len(runes) {
				return true
			}
			if isJoinerScript(runes[i-1]) && isJoinerScript(runes[i+1]) {
				continue
			}
			return true
		}
		// Allow LRM/RLM/ALM only adjacent to RTL script letters.
		if r == 0x200E || r == 0x200F || r == 0x061C {
			hasRTL := (i > 0 && isRTLScript(runes[i-1])) || (i+1 < len(runes) && isRTLScript(runes[i+1]))
			if hasRTL {
				continue
			}
			return true
		}
		// Allow U+FE0F (VS16) immediately after an emoji-capable base rune,
		// or inside standard keycap sequences (0-9, #, * followed by U+FE0F + U+20E3).
		if r == 0xFE0F {
			if i > 0 && isEmojiLike(runes[i-1]) {
				continue
			}
			if i > 0 && i+1 < len(runes) && runes[i+1] == 0x20E3 && isKeycapBase(runes[i-1]) {
				continue
			}
			return true
		}
		// Catch any remaining Cf (format), Co (private use), or unassigned code points.
		if unicode.In(r, unicode.Cf, unicode.Co) {
			return true
		}
		if r > 0x7F && !unicode.IsPrint(r) && !unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

func isKeycapBase(r rune) bool {
	return (r >= '0' && r <= '9') || r == '#' || r == '*'
}

func isEmojiLike(r rune) bool {
	return (r >= 0x1F000 && r <= 0x1FAFF) ||
		(r >= 0x2600 && r <= 0x27BF) ||
		(r >= 0x2300 && r <= 0x23FF) ||
		(r >= 0x2194 && r <= 0x2199) ||
		r == 0x21A9 || r == 0x21AA ||
		(r >= 0x25AA && r <= 0x25AB) ||
		r == 0x25B6 || r == 0x25C0 ||
		(r >= 0x25FB && r <= 0x25FE) ||
		r == 0x2934 || r == 0x2935 ||
		(r >= 0x2B05 && r <= 0x2B07) ||
		r == 0x2B1B || r == 0x2B1C || r == 0x2B50 || r == 0x2B55 ||
		r == 0x00A9 || r == 0x00AE ||
		r == 0x203C || r == 0x2049 || r == 0x2122 || r == 0x2139 ||
		r == 0x24C2 || r == 0x3030 || r == 0x303D || r == 0x3297 || r == 0x3299 ||
		r == 0x200D || r == 0xFE0F
}

func isRTLScript(r rune) bool {
	return unicode.In(r, unicode.Arabic, unicode.Hebrew, unicode.Syriac, unicode.Thaana)
}

func isJoinerScript(r rune) bool {
	return isRTLScript(r) || unicode.In(r, unicode.Devanagari, unicode.Bengali, unicode.Malayalam, unicode.Sinhala, unicode.Tamil)
}
