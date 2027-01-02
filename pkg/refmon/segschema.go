package refmon

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// MaxRawSegmentSchemaBytes caps the raw JSON schema definition size (32 KiB).
	MaxRawSegmentSchemaBytes = 32768
	// DefaultSegmentSchemaMaxBytes is the default max payload size in bytes.
	DefaultSegmentSchemaMaxBytes = 4096
	// MaxSegmentSchemaBytes is the hard ceiling for schema max_bytes.
	MaxSegmentSchemaBytes = 65536
	// MaxSegmentSchemaFields is the maximum number of fields allowed in a schema.
	MaxSegmentSchemaFields = 64
	// DefaultFieldMaxLen is the default max rune length for string fields.
	DefaultFieldMaxLen = 512
	// DefaultFieldMaxItems is the default max array length for string_array fields.
	DefaultFieldMaxItems = 32
	// MaxFieldItemsLimit is the hard ceiling for string_array max_items.
	MaxFieldItemsLimit = 1024
	// DefaultFieldMaxItemLen is the default max rune length per string_array item.
	DefaultFieldMaxItemLen = 128
	// MaxFieldPatternLen is the maximum length of a field RE2 regex pattern.
	MaxFieldPatternLen = 256
	// MaxPatternRepeat caps counted regex repetitions {N} or {N,M} to bound RE2 program size.
	MaxPatternRepeat = 128
	// MaxPatternProgInsts caps the compiled RE2 program instruction count per field pattern.
	MaxPatternProgInsts = 1024
	// MaxEnumValues is the maximum number of allowed enum values per field.
	MaxEnumValues = 256
	// MaxEnumValueLen is the maximum byte length of a single enum value.
	MaxEnumValueLen = 256
)

// FieldSchema defines deterministic validation constraints for one JSON object field.
type FieldSchema struct {
	Type       string   `json:"type"` // "string", "int", "bool", "enum", "string_array"
	Required   bool     `json:"required,omitempty"`
	MinLen     int      `json:"min_len,omitempty"`
	MaxLen     int      `json:"max_len,omitempty"`
	Pattern    string   `json:"pattern,omitempty"` // RE2 regex (auto-anchored), max 256 chars
	Min        *int64   `json:"min,omitempty"`
	Max        *int64   `json:"max,omitempty"`
	Values     []string `json:"values,omitempty"`       // for type="enum"
	MaxItems   int      `json:"max_items,omitempty"`    // for type="string_array"
	MaxItemLen int      `json:"max_item_len,omitempty"` // for type="string_array"
}

// SegmentSchema defines a strict JSON object schema enforced on memory segment payloads
// to block free-form prompt-injection prose smuggling (OWASP ASI06 / MITRE AML.T0080).
// Unknown fields are rejected by default unless AllowUnknownFields is true (or legacy
// RejectUnknownFields is explicitly false).
type SegmentSchema struct {
	Name                string                 `json:"name"`
	MaxBytes            int                    `json:"max_bytes,omitempty"` // default 4096, max 65536
	AllowUnknownFields  bool                   `json:"allow_unknown_fields,omitempty"`
	RejectUnknownFields *bool                  `json:"reject_unknown_fields,omitempty"`
	Fields              map[string]FieldSchema `json:"fields"`

	compiled map[string]*regexp.Regexp
}

func (s *SegmentSchema) allowsUnknownFields() bool {
	if s.AllowUnknownFields {
		return true
	}
	if s.RejectUnknownFields != nil && !*s.RejectUnknownFields {
		return true
	}
	return false
}

func isValidSchemaFieldName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func checkRegexAST(re *syntax.Regexp) error {
	if re == nil {
		return nil
	}
	if re.Op == syntax.OpRepeat {
		if re.Min > MaxPatternRepeat || re.Max > MaxPatternRepeat {
			return fmt.Errorf("regex repetition exceeds maximum %d", MaxPatternRepeat)
		}
	}
	for _, sub := range re.Sub {
		if err := checkRegexAST(sub); err != nil {
			return err
		}
	}
	return nil
}

// compileAnchoredPattern anchors pattern with ^(?:...)$ and enforces repetition
// and RE2 compiled-program size bounds.
func compileAnchoredPattern(pattern string) (*regexp.Regexp, error) {
	if len(pattern) > MaxFieldPatternLen {
		return nil, fmt.Errorf("pattern length %d exceeds max %d", len(pattern), MaxFieldPatternLen)
	}
	anchored := "^(?:" + pattern + ")$"
	syn, err := syntax.Parse(anchored, syntax.Perl)
	if err != nil {
		return nil, err
	}
	if err := checkRegexAST(syn); err != nil {
		return nil, err
	}
	prog, err := syntax.Compile(syn.Simplify())
	if err != nil {
		return nil, err
	}
	if len(prog.Inst) > MaxPatternProgInsts {
		return nil, fmt.Errorf("compiled regex program size %d exceeds max %d", len(prog.Inst), MaxPatternProgInsts)
	}
	return regexp.Compile(anchored)
}

// ParseSegmentSchema strictly parses and validates a JSON segment schema definition,
// applying safe defaults for omitted bounds (max_bytes, max_len, max_items, max_item_len).
func ParseSegmentSchema(raw string) (*SegmentSchema, error) {
	if len(raw) > MaxRawSegmentSchemaBytes {
		return nil, fmt.Errorf("segment schema size %d exceeds maximum %d bytes", len(raw), MaxRawSegmentSchemaBytes)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("segment schema is empty")
	}
	if !strings.HasPrefix(trimmed, "{") {
		return nil, fmt.Errorf("segment schema must be a JSON object")
	}

	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.DisallowUnknownFields()

	var schema SegmentSchema
	if err := dec.Decode(&schema); err != nil {
		return nil, fmt.Errorf("invalid segment schema JSON: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("segment schema contains trailing data after JSON object")
	}

	if schema.AllowUnknownFields && schema.RejectUnknownFields != nil && *schema.RejectUnknownFields {
		return nil, fmt.Errorf("conflicting allow_unknown_fields=true and reject_unknown_fields=true")
	}

	if utf8.RuneCountInString(schema.Name) > 128 {
		return nil, fmt.Errorf("segment schema name exceeds 128 characters")
	}
	if HasDisallowedInvisibleUnicode(schema.Name) {
		return nil, fmt.Errorf("segment schema name contains disallowed invisible unicode")
	}

	if schema.MaxBytes < 0 {
		return nil, fmt.Errorf("segment schema max_bytes cannot be negative")
	}
	if schema.MaxBytes == 0 {
		schema.MaxBytes = DefaultSegmentSchemaMaxBytes
	}
	if schema.MaxBytes > MaxSegmentSchemaBytes {
		return nil, fmt.Errorf("segment schema max_bytes %d exceeds maximum %d", schema.MaxBytes, MaxSegmentSchemaBytes)
	}

	if len(schema.Fields) == 0 {
		return nil, fmt.Errorf("segment schema must define at least one field")
	}
	if len(schema.Fields) > MaxSegmentSchemaFields {
		return nil, fmt.Errorf("segment schema defines %d fields (max %d)", len(schema.Fields), MaxSegmentSchemaFields)
	}

	names := make([]string, 0, len(schema.Fields))
	for name := range schema.Fields {
		names = append(names, name)
	}
	slices.Sort(names)

	compiled := make(map[string]*regexp.Regexp)
	for _, name := range names {
		if !isValidSchemaFieldName(name) {
			return nil, fmt.Errorf("invalid field name %q (must match ^[a-zA-Z0-9_.-]{1,64}$)", name)
		}
		fs := schema.Fields[name]

		if fs.MinLen < 0 || fs.MaxLen < 0 {
			return nil, fmt.Errorf("field %q: min_len and max_len cannot be negative", name)
		}
		if fs.MaxItems < 0 || fs.MaxItemLen < 0 {
			return nil, fmt.Errorf("field %q: max_items and max_item_len cannot be negative", name)
		}
		if fs.Min != nil && fs.Max != nil && *fs.Min > *fs.Max {
			return nil, fmt.Errorf("field %q: min (%d) exceeds max (%d)", name, *fs.Min, *fs.Max)
		}

		switch fs.Type {
		case "string":
			if fs.Min != nil || fs.Max != nil {
				return nil, fmt.Errorf("field %q: min/max constraints are only valid for int fields", name)
			}
			if len(fs.Values) > 0 {
				return nil, fmt.Errorf("field %q: values constraint is only valid for enum fields", name)
			}
			if fs.MaxItems > 0 || fs.MaxItemLen > 0 {
				return nil, fmt.Errorf("field %q: max_items/max_item_len constraints are only valid for string_array fields", name)
			}
			if fs.MaxLen == 0 {
				fs.MaxLen = DefaultFieldMaxLen
			}
			if fs.MaxLen > MaxSegmentSchemaBytes {
				return nil, fmt.Errorf("field %q: max_len %d exceeds maximum %d", name, fs.MaxLen, MaxSegmentSchemaBytes)
			}
			if fs.MinLen > fs.MaxLen {
				return nil, fmt.Errorf("field %q: min_len (%d) exceeds max_len (%d)", name, fs.MinLen, fs.MaxLen)
			}
			if fs.Pattern != "" {
				re, err := compileAnchoredPattern(fs.Pattern)
				if err != nil {
					return nil, fmt.Errorf("field %q: invalid regex pattern: %w", name, err)
				}
				compiled[name] = re
			}

		case "int":
			if fs.MinLen > 0 || fs.MaxLen > 0 {
				return nil, fmt.Errorf("field %q: min_len/max_len constraints are only valid for string fields", name)
			}
			if fs.Pattern != "" {
				return nil, fmt.Errorf("field %q: pattern constraint is not valid for int fields", name)
			}
			if len(fs.Values) > 0 {
				return nil, fmt.Errorf("field %q: values constraint is only valid for enum fields", name)
			}
			if fs.MaxItems > 0 || fs.MaxItemLen > 0 {
				return nil, fmt.Errorf("field %q: max_items/max_item_len constraints are only valid for string_array fields", name)
			}

		case "bool":
			if fs.MinLen > 0 || fs.MaxLen > 0 {
				return nil, fmt.Errorf("field %q: min_len/max_len constraints are only valid for string fields", name)
			}
			if fs.Pattern != "" {
				return nil, fmt.Errorf("field %q: pattern constraint is not valid for bool fields", name)
			}
			if fs.Min != nil || fs.Max != nil {
				return nil, fmt.Errorf("field %q: min/max constraints are only valid for int fields", name)
			}
			if len(fs.Values) > 0 {
				return nil, fmt.Errorf("field %q: values constraint is only valid for enum fields", name)
			}
			if fs.MaxItems > 0 || fs.MaxItemLen > 0 {
				return nil, fmt.Errorf("field %q: max_items/max_item_len constraints are only valid for string_array fields", name)
			}

		case "enum":
			if fs.MinLen > 0 || fs.MaxLen > 0 {
				return nil, fmt.Errorf("field %q: min_len/max_len constraints are only valid for string fields", name)
			}
			if fs.Pattern != "" {
				return nil, fmt.Errorf("field %q: pattern constraint is not valid for enum fields", name)
			}
			if fs.Min != nil || fs.Max != nil {
				return nil, fmt.Errorf("field %q: min/max constraints are only valid for int fields", name)
			}
			if fs.MaxItems > 0 || fs.MaxItemLen > 0 {
				return nil, fmt.Errorf("field %q: max_items/max_item_len constraints are only valid for string_array fields", name)
			}
			if len(fs.Values) == 0 {
				return nil, fmt.Errorf("field %q: enum type requires non-empty values", name)
			}
			if len(fs.Values) > MaxEnumValues {
				return nil, fmt.Errorf("field %q: enum defines %d values (max %d)", name, len(fs.Values), MaxEnumValues)
			}
			for _, v := range fs.Values {
				if len(v) > MaxEnumValueLen {
					return nil, fmt.Errorf("field %q: enum value length %d exceeds max %d bytes", name, len(v), MaxEnumValueLen)
				}
				if HasDisallowedInvisibleUnicode(v) {
					return nil, fmt.Errorf("field %q: enum value contains disallowed invisible unicode", name)
				}
			}

		case "string_array":
			if fs.MinLen > 0 || fs.MaxLen > 0 {
				return nil, fmt.Errorf("field %q: min_len/max_len constraints are only valid for string fields", name)
			}
			if fs.Min != nil || fs.Max != nil {
				return nil, fmt.Errorf("field %q: min/max constraints are only valid for int fields", name)
			}
			if len(fs.Values) > 0 {
				return nil, fmt.Errorf("field %q: values constraint is only valid for enum fields", name)
			}
			if fs.MaxItems == 0 {
				fs.MaxItems = DefaultFieldMaxItems
			}
			if fs.MaxItems > MaxFieldItemsLimit {
				return nil, fmt.Errorf("field %q: max_items %d exceeds maximum %d", name, fs.MaxItems, MaxFieldItemsLimit)
			}
			if fs.MaxItemLen == 0 {
				fs.MaxItemLen = DefaultFieldMaxItemLen
			}
			if fs.MaxItemLen > MaxSegmentSchemaBytes {
				return nil, fmt.Errorf("field %q: max_item_len %d exceeds maximum %d", name, fs.MaxItemLen, MaxSegmentSchemaBytes)
			}
			if fs.Pattern != "" {
				re, err := compileAnchoredPattern(fs.Pattern)
				if err != nil {
					return nil, fmt.Errorf("field %q: invalid regex pattern: %w", name, err)
				}
				compiled[name] = re
			}

		default:
			return nil, fmt.Errorf("field %q: unknown type %q", name, fs.Type)
		}

		schema.Fields[name] = fs
	}

	schema.compiled = compiled
	return &schema, nil
}

// decodeStrictJSONObject decodes exactly one JSON object with UseNumber() enabled,
// rejecting non-objects, duplicate keys, and trailing tokens/garbage.
func decodeStrictJSONObject(payload string) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(payload))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("payload is not valid JSON: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, fmt.Errorf("payload must be a JSON object")
	}

	obj := make(map[string]any)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("payload has invalid JSON object key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("payload JSON object key must be a string")
		}
		if _, dup := obj[key]; dup {
			return nil, fmt.Errorf("payload contains duplicate JSON key %q", key)
		}
		var val any
		if err := dec.Decode(&val); err != nil {
			return nil, fmt.Errorf("payload has invalid value for field %q: %w", key, err)
		}
		obj[key] = val
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("payload has unterminated JSON object: %w", err)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, fmt.Errorf("payload has malformed JSON object terminator")
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("payload contains trailing data after JSON object")
	}

	return obj, nil
}

// ValidatePayloadAgainstSchema strictly validates a JSON object payload against schema.
func ValidatePayloadAgainstSchema(schema *SegmentSchema, payload string) error {
	_, err := ValidateAndCanonicalizePayload(schema, payload)
	return err
}

// ValidateAndCanonicalizePayload validates payload against schema and returns deterministic
// sorted-key compact JSON containing ONLY validated declared fields. Raw caller bytes,
// whitespace quirks, and unknown keys are never preserved in the returned JSON.
func ValidateAndCanonicalizePayload(schema *SegmentSchema, payload string) (string, error) {
	if schema == nil {
		return "", fmt.Errorf("segment schema is nil")
	}
	if len(payload) == 0 {
		return "", fmt.Errorf("payload is empty")
	}

	maxBytes := schema.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultSegmentSchemaMaxBytes
	}
	if maxBytes > MaxSegmentSchemaBytes {
		maxBytes = MaxSegmentSchemaBytes
	}
	if len(payload) > maxBytes {
		return "", fmt.Errorf("payload length %d exceeds max_bytes %d", len(payload), maxBytes)
	}
	if !utf8.ValidString(payload) {
		return "", fmt.Errorf("payload is not valid UTF-8")
	}

	obj, err := decodeStrictJSONObject(payload)
	if err != nil {
		return "", err
	}

	if !schema.allowsUnknownFields() {
		unknown := make([]string, 0)
		for k := range obj {
			if _, ok := schema.Fields[k]; !ok {
				unknown = append(unknown, k)
			}
		}
		if len(unknown) > 0 {
			slices.Sort(unknown)
			return "", fmt.Errorf("unknown field %q not permitted by schema", unknown[0])
		}
	}

	names := make([]string, 0, len(schema.Fields))
	for name := range schema.Fields {
		names = append(names, name)
	}
	slices.Sort(names)

	canonical := make(map[string]any, len(names))
	for _, name := range names {
		fs := schema.Fields[name]
		val, present := obj[name]
		if !present || val == nil {
			if fs.Required {
				return "", fmt.Errorf("missing required field %q", name)
			}
			continue
		}

		switch fs.Type {
		case "string":
			s, ok := val.(string)
			if !ok {
				return "", fmt.Errorf("field %q must be a string", name)
			}
			if HasDisallowedInvisibleUnicode(s) {
				return "", fmt.Errorf("field %q contains disallowed invisible unicode", name)
			}
			runeLen := utf8.RuneCountInString(s)
			maxLen := fs.MaxLen
			if maxLen <= 0 {
				maxLen = DefaultFieldMaxLen
			}
			if runeLen < fs.MinLen {
				return "", fmt.Errorf("field %q length %d is below min_len %d", name, runeLen, fs.MinLen)
			}
			if runeLen > maxLen {
				return "", fmt.Errorf("field %q length %d exceeds max_len %d", name, runeLen, maxLen)
			}
			if fs.Pattern != "" {
				re, err := schema.fieldRegex(name, fs.Pattern)
				if err != nil {
					return "", fmt.Errorf("field %q: invalid regex pattern: %w", name, err)
				}
				if !re.MatchString(s) {
					return "", fmt.Errorf("field %q does not match required pattern", name)
				}
			}
			canonical[name] = s

		case "int":
			num, ok := val.(json.Number)
			if !ok {
				return "", fmt.Errorf("field %q must be an integer", name)
			}
			n, err := strconv.ParseInt(num.String(), 10, 64)
			if err != nil {
				return "", fmt.Errorf("field %q must be an exact base-10 integer (got %q)", name, num.String())
			}
			if fs.Min != nil && n < *fs.Min {
				return "", fmt.Errorf("field %q value %d is below min %d", name, n, *fs.Min)
			}
			if fs.Max != nil && n > *fs.Max {
				return "", fmt.Errorf("field %q value %d exceeds max %d", name, n, *fs.Max)
			}
			canonical[name] = n

		case "bool":
			b, ok := val.(bool)
			if !ok {
				return "", fmt.Errorf("field %q must be a boolean", name)
			}
			canonical[name] = b

		case "enum":
			s, ok := val.(string)
			if !ok {
				return "", fmt.Errorf("field %q must be a string", name)
			}
			if HasDisallowedInvisibleUnicode(s) {
				return "", fmt.Errorf("field %q contains disallowed invisible unicode", name)
			}
			if !slices.Contains(fs.Values, s) {
				return "", fmt.Errorf("field %q value %q is not in allowed enum values", name, s)
			}
			canonical[name] = s

		case "string_array":
			arr, ok := val.([]any)
			if !ok {
				return "", fmt.Errorf("field %q must be an array of strings", name)
			}
			maxItems := fs.MaxItems
			if maxItems <= 0 {
				maxItems = DefaultFieldMaxItems
			}
			maxItemLen := fs.MaxItemLen
			if maxItemLen <= 0 {
				maxItemLen = DefaultFieldMaxItemLen
			}
			if len(arr) > maxItems {
				return "", fmt.Errorf("field %q has %d items (max %d)", name, len(arr), maxItems)
			}
			var re *regexp.Regexp
			if fs.Pattern != "" {
				var err error
				re, err = schema.fieldRegex(name, fs.Pattern)
				if err != nil {
					return "", fmt.Errorf("field %q: invalid regex pattern: %w", name, err)
				}
			}
			outArr := make([]string, len(arr))
			for i, item := range arr {
				s, ok := item.(string)
				if !ok {
					return "", fmt.Errorf("field %q[%d] must be a string", name, i)
				}
				if HasDisallowedInvisibleUnicode(s) {
					return "", fmt.Errorf("field %q[%d] contains disallowed invisible unicode", name, i)
				}
				if utf8.RuneCountInString(s) > maxItemLen {
					return "", fmt.Errorf("field %q[%d] length exceeds max_item_len %d", name, i, maxItemLen)
				}
				if re != nil && !re.MatchString(s) {
					return "", fmt.Errorf("field %q[%d] does not match required pattern", name, i)
				}
				outArr[i] = s
			}
			canonical[name] = outArr

		default:
			return "", fmt.Errorf("field %q has unknown type %q", name, fs.Type)
		}
	}

	b, err := json.Marshal(canonical)
	if err != nil {
		return "", fmt.Errorf("canonicalize payload: %w", err)
	}
	if len(b) > maxBytes {
		return "", fmt.Errorf("canonical payload length %d exceeds max_bytes %d", len(b), maxBytes)
	}
	return string(b), nil
}

func (s *SegmentSchema) fieldRegex(name, pattern string) (*regexp.Regexp, error) {
	if s.compiled != nil {
		if re, ok := s.compiled[name]; ok && re != nil {
			return re, nil
		}
	}
	return compileAnchoredPattern(pattern)
}
