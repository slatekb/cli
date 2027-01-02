package refmon

import (
	"strings"
	"unicode"
)

const (
	// KeywordStuffingRepeatThreshold is the minimum single-term repeat threshold for short notes.
	// Longer documents scale the threshold as max(KeywordStuffingRepeatThreshold, totalTokens/18).
	KeywordStuffingRepeatThreshold = 10
	// KeywordStuffingScaleDivisor scales the repeat threshold linearly with document token count.
	KeywordStuffingScaleDivisor = 18
	// KeywordStuffingMinTokens is the minimum total token count before uniqueRatio triggers.
	KeywordStuffingMinTokens = 40
	// KeywordStuffingMinUniqueRatio flags low-diversity floods (uniqueRatio < 0.25).
	KeywordStuffingMinUniqueRatio = 0.25
)

// anomalyStopwords lists only tiny English function words (len >= 2) that legitimately repeat
// in normal prose without indicating BM25 keyword stuffing. Searchable content and programming
// terms (error, type, default, import, value, return, string, etc.) are intentionally excluded.
var anomalyStopwords = map[string]struct{}{
	// 2-letter English function words
	"am": {}, "an": {}, "as": {}, "at": {}, "be": {}, "by": {},
	"do": {}, "he": {}, "if": {}, "in": {}, "is": {}, "it": {},
	"me": {}, "my": {}, "no": {}, "of": {}, "on": {}, "or": {},
	"so": {}, "to": {}, "up": {}, "us": {}, "we": {},
	// 3+ letter English function words
	"the": {}, "and": {}, "for": {}, "are": {}, "but": {}, "not": {},
	"you": {}, "all": {}, "can": {}, "had": {}, "her": {}, "was": {},
	"one": {}, "our": {}, "out": {}, "has": {}, "him": {}, "his": {},
	"how": {}, "its": {}, "may": {}, "she": {}, "too": {}, "who": {},
	"did": {}, "that": {}, "with": {}, "have": {}, "this": {}, "will": {},
	"your": {}, "from": {}, "they": {}, "been": {}, "some": {}, "very": {},
	"when": {}, "here": {}, "just": {}, "like": {}, "many": {}, "more": {},
	"only": {}, "over": {}, "such": {}, "than": {}, "them": {}, "were": {},
	"what": {}, "into": {}, "also": {}, "after": {}, "where": {}, "most": {},
	"other": {}, "should": {}, "their": {}, "there": {}, "these": {}, "those": {},
	"would": {}, "about": {}, "could": {}, "which": {}, "while": {}, "being": {},
	"each": {}, "then": {}, "because": {}, "does": {}, "must": {}, "same": {},
	"still": {}, "under": {}, "without": {}, "between": {}, "through": {},
	"before": {}, "during": {}, "since": {},
}

// foldDiacritic folds lowercased Latin-1 accented letters to their ASCII base
// letter to match SQLite FTS5 unicode61 remove_diacritics=1 without external deps.
func foldDiacritic(r rune) rune {
	switch r {
	case 'à', 'á', 'â', 'ã', 'ä', 'å':
		return 'a'
	case 'ç':
		return 'c'
	case 'è', 'é', 'ê', 'ë':
		return 'e'
	case 'ì', 'í', 'î', 'ï':
		return 'i'
	case 'ñ':
		return 'n'
	case 'ò', 'ó', 'ô', 'õ', 'ö', 'ø':
		return 'o'
	case 'ù', 'ú', 'û', 'ü':
		return 'u'
	case 'ý', 'ÿ':
		return 'y'
	default:
		return r
	}
}

// DetectKeywordStuffing inspects entry title, body, and optional tags for BM25
// retrieval-flood keyword stuffing (OWASP ASI06 / MITRE AML.T0080).
//
// It tokenizes Unicode alphanumeric words (lowercased, diacritic-folded, rune
// length >= 2) in O(n) time and flags stuffed=true when:
//   - any single non-stopword token repeats >= max(10, totalTokens/18) times, OR
//   - totalTokens >= 40 and uniqueRatio < 0.25.
func DetectKeywordStuffing(title, body string, tags ...string) (stuffed bool, maxRepeat int, uniqueRatio float64) {
	counts := make(map[string]int)
	totalTokens := 0

	var tok strings.Builder
	runeLen := 0
	flush := func() {
		if runeLen >= 2 {
			w := tok.String()
			counts[w]++
			totalTokens++
		}
		tok.Reset()
		runeLen = 0
	}

	scanText := func(s string) {
		for _, r := range s {
			if unicode.Is(unicode.Mn, r) {
				// Strip combining diacritical marks inside tokens (NFD folding).
				continue
			}
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				tok.WriteRune(foldDiacritic(unicode.ToLower(r)))
				runeLen++
			} else if runeLen > 0 {
				flush()
			}
		}
		if runeLen > 0 {
			flush()
		}
	}

	scanText(title)
	scanText(body)
	for _, tag := range tags {
		scanText(tag)
	}

	if totalTokens == 0 {
		return false, 0, 1.0
	}

	uniqueRatio = float64(len(counts)) / float64(totalTokens)
	for w, c := range counts {
		if _, stop := anomalyStopwords[w]; stop {
			continue
		}
		if c > maxRepeat {
			maxRepeat = c
		}
	}

	threshold := max(KeywordStuffingRepeatThreshold, totalTokens/KeywordStuffingScaleDivisor)
	if maxRepeat >= threshold {
		stuffed = true
	} else if totalTokens >= KeywordStuffingMinTokens && uniqueRatio < KeywordStuffingMinUniqueRatio {
		stuffed = true
	}
	return stuffed, maxRepeat, uniqueRatio
}
