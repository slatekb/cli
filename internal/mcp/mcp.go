package mcp

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/slatekb/cli/internal/client"
	"github.com/slatekb/cli/internal/config"
	"github.com/slatekb/cli/internal/version"
)

//go:embed tools.json
var toolsJSON []byte

type toolSchema struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

var (
	parsedTools  []toolSchema
	toolsByName  map[string]toolSchema
	compactTools json.RawMessage
)

func init() {
	if err := json.Unmarshal(toolsJSON, &parsedTools); err != nil {
		panic("invalid embedded tools.json: " + err.Error())
	}
	toolsByName = make(map[string]toolSchema, len(parsedTools))
	for _, t := range parsedTools {
		toolsByName[t.Name] = t
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, toolsJSON); err != nil {
		panic("compact embedded tools.json: " + err.Error())
	}
	compactTools = json.RawMessage(buf.Bytes())
}

// ToolNames returns the list of advertised MCP tool names.
func ToolNames() []string {
	out := make([]string, len(parsedTools))
	for i, t := range parsedTools {
		out[i] = t.Name
	}
	return out
}

func schemaValueOK(val any, spec map[string]any) bool {
	if spec == nil {
		return false
	}
	kind, _ := spec["type"].(string)
	least := 1.0
	if m, ok := spec["minimum"].(float64); ok {
		least = m
	}
	switch v := val.(type) {
	case map[string]any:
		return kind == "object"
	case string:
		return kind == "string"
	case bool:
		return kind == "boolean"
	case float64:
		return kind == "integer" && math.Trunc(v) == v && v >= least && v < 9223372036854775808.0
	case []any:
		if kind != "array" {
			return false
		}
		itemSpec, _ := spec["items"].(map[string]any)
		for _, item := range v {
			if !schemaValueOK(item, itemSpec) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// ValidateToolArguments validates MCP tool call arguments against embedded tools.json.
func ValidateToolArguments(asked string, rawArgs any) error {
	name := client.ToolNow(asked)
	tool, ok := toolsByName[name]
	if !ok {
		return fmt.Errorf("unknown tool: %s", asked)
	}
	var args map[string]any
	if rawArgs != nil {
		m, ok := rawArgs.(map[string]any)
		if !ok {
			return fmt.Errorf("arguments must be an object")
		}
		args = m
	} else {
		args = map[string]any{}
	}
	spec := tool.InputSchema
	if reqs, ok := spec["required"].([]any); ok {
		for _, r := range reqs {
			rs, _ := r.(string)
			if _, has := args[rs]; !has {
				return fmt.Errorf("missing argument: %s", rs)
			}
		}
	}
	props, _ := spec["properties"].(map[string]any)
	for k, v := range args {
		propRaw, ok := props[k]
		if !ok {
			return fmt.Errorf("unsupported argument: %s", k)
		}
		prop, _ := propRaw.(map[string]any)
		if !schemaValueOK(v, prop) {
			return fmt.Errorf("invalid argument: %s", k)
		}
	}
	return nil
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func replyErr(id json.RawMessage, code int, msg string) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	b, _ := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{
		JSONRPC: "2.0",
		ID:      id,
		Error: struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}{Code: code, Message: msg},
	})
	return b
}

func replyResult(id json.RawMessage, result any) []byte {
	b, _ := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  any             `json:"result"`
	}{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	})
	return b
}

func replyTool(id json.RawMessage, text string, isErr bool) []byte {
	type textContent struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	return replyResult(id, struct {
		Content []textContent `json:"content"`
		IsError bool          `json:"isError"`
	}{
		Content: []textContent{{Type: "text", Text: text}},
		IsError: isErr,
	})
}

// Dispatch processes one JSON-RPC 2.0 MCP line and returns the reply JSON (or nil for notifications).
func Dispatch(cfg *config.Config, line string, send client.SendFunc) []byte {
	var req rpcRequest
	if err := json.Unmarshal([]byte(line), &req); err != nil {
		return replyErr(json.RawMessage("null"), -32700, "parse error")
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		return replyErr(req.ID, -32600, "invalid request")
	}
	// Notifications have no id and must never emit output.
	if len(bytes.TrimSpace(req.ID)) == 0 {
		return nil
	}

	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
			ClientInfo      struct {
				Name string `json:"name"`
			} `json:"clientInfo"`
		}
		if len(req.Params) > 0 {
			_ = json.Unmarshal(req.Params, &params)
		}
		if cname := params.ClientInfo.Name; cname != "" {
			if cfg.Agent == "" {
				cfg.Agent = cname
			}
			if cfg.Provider == "" {
				cfg.Provider = config.InferProvider(cname)
			}
		}
		pv := params.ProtocolVersion
		if pv == "" {
			pv = "2024-11-05"
		}
		return replyResult(req.ID, map[string]any{
			"protocolVersion": pv,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]any{
				"name":    "SlateKB",
				"version": version.Version,
			},
		})

	case "ping":
		return replyResult(req.ID, map[string]any{})

	case "tools/list":
		return replyResult(req.ID, map[string]any{
			"tools": compactTools,
		})

	case "tools/call":
		var params struct {
			Name      string `json:"name"`
			Arguments any    `json:"arguments"`
		}
		if len(req.Params) > 0 {
			_ = json.Unmarshal(req.Params, &params)
		}
		if err := ValidateToolArguments(params.Name, params.Arguments); err != nil {
			return replyTool(req.ID, err.Error(), true)
		}
		argsMap, _ := params.Arguments.(map[string]any)
		body, err := client.ExecuteTool(cfg, params.Name, argsMap, send)
		if err != nil {
			return replyTool(req.ID, err.Error(), true)
		}
		return replyTool(req.ID, string(body), false)

	default:
		return replyErr(req.ID, -32601, "method not found: "+req.Method)
	}
}

// Serve runs the line-delimited stdio MCP loop.
func Serve(cfg *config.Config, in io.Reader, out io.Writer, send client.SendFunc) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		reply := Dispatch(cfg, line, send)
		if len(reply) > 0 {
			if _, err := fmt.Fprintln(out, string(reply)); err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}
