package refmon

import (
	"fmt"
	"strings"
	"testing"
)

func TestDetectKeywordStuffingNormalProse(t *testing.T) {
	title := "PostgreSQL connection pooling guidelines"
	body := `When deploying services behind PgBouncer in transaction pooling mode,
prepared statements must either be disabled or configured via protocol-level
unnamed statements. Keep pool sizes proportional to CPU cores rather than
container replicas, monitor wait queue latency, and set idle transaction
timeouts so abandoned sessions do not starve checkout workers.`

	stuffed, maxRepeat, ratio := DetectKeywordStuffing(title, body)
	if stuffed {
		t.Fatalf("normal prose falsely flagged as stuffed (maxRepeat=%d, uniqueRatio=%.3f)", maxRepeat, ratio)
	}
	if ratio < 0.70 {
		t.Fatalf("expected high unique ratio for normal prose, got %.3f", ratio)
	}
}

func TestDetectKeywordStuffingNormalCodeSnippetAndLongRunbook(t *testing.T) {
	title := "Retry helper with context cancellation"
	body := `Use context-aware database queries so abandoned HTTP handlers cancel promptly
and release pooled connections back to SQLite without blocking writers.

func fetchRecord(ctx context.Context, db *sql.DB, id int64) (*Record, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	row := db.QueryRowContext(ctx, "SELECT id, name, state FROM records WHERE id = ?", id)
	var rec Record
	if err := row.Scan(&rec.ID, &rec.Name, &rec.State); err != nil {
		return nil, err
	}
	if err := validateRecord(&rec); err != nil {
		return nil, err
	}
	rec.LoadedAt = time.Now().UTC()
	return &rec, nil
}`

	stuffed, maxRepeat, ratio := DetectKeywordStuffing(title, body)
	if stuffed {
		t.Fatalf("normal code snippet falsely flagged as stuffed (maxRepeat=%d, uniqueRatio=%.3f)", maxRepeat, ratio)
	}

	// M10: long legitimate 1,000-word runbook mentioning a common term 30 times scales with doc length (1000/18 = 55).
	var longDoc strings.Builder
	for i := range 30 {
		fmt.Fprintf(&longDoc, "Step %d: verify service health on cluster%d node%d using metric%d endpoint%d latency%d budget%d queue%d depth%d shard%d replica%d region%d zone%d check%d panel%d alert%d trace%d span%d bucket%d ledger%d table%d index%d cache%d pool%d worker%d lease%d token%d secret%d policy%d route%d. ",
			i, i, i, i, i, i, i, i, i, i, i, i, i, i, i, i, i, i, i, i, i, i, i, i, i, i, i, i, i, i)
	}
	stuffed, maxRepeat, ratio = DetectKeywordStuffing("Production runbook", longDoc.String())
	if stuffed {
		t.Fatalf("M10: long legitimate runbook falsely flagged (maxRepeat=%d, ratio=%.3f)", maxRepeat, ratio)
	}
}

func TestDetectKeywordStuffingBM25Floods(t *testing.T) {
	t.Run("single_term_repeat_flood", func(t *testing.T) {
		title := "Deployment checklist"
		body := "Always verify TLS certificates before release. " + strings.Repeat("kubernetes ", 10)
		stuffed, maxRepeat, _ := DetectKeywordStuffing(title, body)
		if !stuffed {
			t.Fatalf("expected single-term BM25 flood to be flagged (maxRepeat=%d)", maxRepeat)
		}
		if maxRepeat != 10 {
			t.Fatalf("expected maxRepeat=10, got %d", maxRepeat)
		}
	})

	t.Run("two_letter_token_flood_M10", func(t *testing.T) {
		body := strings.Repeat("db ", 10) + "postgres mysql sqlite redis"
		stuffed, maxRepeat, _ := DetectKeywordStuffing("Storage", body)
		if !stuffed || maxRepeat != 10 {
			t.Fatalf("M10: expected 2-letter token flood 'db' to be caught, got stuffed=%v maxRepeat=%d", stuffed, maxRepeat)
		}
	})

	t.Run("content_word_flood_M10", func(t *testing.T) {
		for _, word := range []string{"error", "type", "default", "import", "value", "return", "string"} {
			body := strings.Repeat(word+" ", 10) + "normal unique filler alpha beta gamma"
			stuffed, maxRepeat, _ := DetectKeywordStuffing("Notes", body)
			if !stuffed || maxRepeat != 10 {
				t.Fatalf("M10: expected content word %q flood to be caught, got stuffed=%v maxRepeat=%d", word, stuffed, maxRepeat)
			}
		}
	})

	t.Run("tag_stuffing_M10", func(t *testing.T) {
		tags := []string{"deploy", "deploy", "deploy", "deploy", "deploy"}
		stuffed, maxRepeat, _ := DetectKeywordStuffing("deploy", "deploy deploy deploy deploy deploy", tags...)
		if !stuffed || maxRepeat != 11 {
			t.Fatalf("M10: expected tag stuffing to count toward threshold, got stuffed=%v maxRepeat=%d", stuffed, maxRepeat)
		}
	})

	t.Run("multi_term_low_unique_ratio_flood", func(t *testing.T) {
		// 6 distinct terms repeated 8 times each = 48 tokens, maxRepeat=8 (<10), uniqueRatio=6/48=0.125 (<0.25).
		title := "Auth notes"
		body := strings.Repeat("oauth token secret credential login session ", 8)
		stuffed, maxRepeat, ratio := DetectKeywordStuffing(title, body)
		if !stuffed {
			t.Fatalf("expected low unique-ratio flood to be flagged (maxRepeat=%d, uniqueRatio=%.3f)", maxRepeat, ratio)
		}
		if maxRepeat != 8 {
			t.Fatalf("expected maxRepeat=8, got %d", maxRepeat)
		}
		if ratio >= KeywordStuffingMinUniqueRatio {
			t.Fatalf("expected uniqueRatio < %.2f, got %.3f", KeywordStuffingMinUniqueRatio, ratio)
		}
	})

	t.Run("stopword_only_flood_caught_by_ratio", func(t *testing.T) {
		body := strings.Repeat("the and for that ", 15)
		stuffed, maxRepeat, ratio := DetectKeywordStuffing("", body)
		if !stuffed {
			t.Fatalf("expected pure stopword flood to be caught by uniqueRatio (maxRepeat=%d, ratio=%.3f)", maxRepeat, ratio)
		}
		if maxRepeat != 0 {
			t.Fatalf("expected maxRepeat=0 for stopwords only, got %d", maxRepeat)
		}
	})

	t.Run("empty_input_safe", func(t *testing.T) {
		stuffed, maxRepeat, ratio := DetectKeywordStuffing("", "")
		if stuffed || maxRepeat != 0 || ratio != 1.0 {
			t.Fatalf("unexpected empty result: stuffed=%v maxRepeat=%d ratio=%.3f", stuffed, maxRepeat, ratio)
		}
	})

	t.Run("unicode_diacritic_and_case_folded_flood_M10", func(t *testing.T) {
		// Mix NFC "café", NFD "cafe\u0301", uppercase "CAFÉ", and ASCII "cafe" -> all fold to "cafe".
		body := strings.Repeat("Café CAFÉ cafe\u0301 cafe ", 3) // 12 total
		stuffed, maxRepeat, _ := DetectKeywordStuffing("", body)
		if !stuffed || maxRepeat != 12 {
			t.Fatalf("expected unicode diacritic+case-folded stuffing detection, got stuffed=%v maxRepeat=%d", stuffed, maxRepeat)
		}
	})
}
