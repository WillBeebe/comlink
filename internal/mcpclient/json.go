// Package mcpclient implements the narrow Streamable HTTP MCP client subset
// required by comlink/endpoint using only the Go standard library.
package mcpclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
)

const jsonrpcVersion = "2.0"

// CallToolResult holds the decoded result of an MCP tools/call response.
// StructuredContent preserves the raw JSON payload without float64 coercion.
// Text preserves text content parts in wire order.
type CallToolResult struct {
	StructuredContent json.RawMessage
	Text              []string
	IsError           bool
}

// LoggingMessage carries a server-sent notifications/message payload.
// Data preserves the raw JSON value without float64 coercion.
type LoggingMessage struct {
	Logger string
	Level  string
	Data   json.RawMessage
}

// RPCError represents a JSON-RPC 2.0 error object returned by the server.
type RPCError struct {
	Code    int64
	Message string
	Data    json.RawMessage
}

func (e *RPCError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("jsonrpc error %d", e.Code)
}

type initializeResult struct {
	ProtocolVersion string
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int64  `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcNotification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type incomingMessage struct {
	isResponse bool
	idRaw      json.RawMessage
	method     string
	params     json.RawMessage
	result     json.RawMessage
	hasResult  bool
	rpcErr     *RPCError
	hasError   bool
}

// decodeObjectFields parses a single JSON object into exact, case-sensitive
// keys while rejecting duplicate keys, non-objects, malformed syntax, and
// trailing tokens. Numbers and nested values remain exact json.RawMessage.
func decodeObjectFields(data []byte) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("empty JSON value")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, fmt.Errorf("expected JSON object, got %T", tok)
	}

	fields := make(map[string]json.RawMessage)
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("invalid JSON object key: %w", err)
		}
		key, ok := ktok.(string)
		if !ok {
			return nil, fmt.Errorf("expected JSON string key, got %T", ktok)
		}
		if _, dup := fields[key]; dup {
			return nil, fmt.Errorf("duplicate JSON key %q", key)
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, fmt.Errorf("invalid JSON value for %q: %w", key, err)
		}
		fields[key] = bytes.Clone(bytes.TrimSpace(raw))
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("unterminated JSON object: %w", err)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, fmt.Errorf("expected closing brace, got %v", endTok)
	}
	if extra, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("trailing JSON error: %w", err)
		}
		return nil, fmt.Errorf("unexpected trailing JSON token %v", extra)
	}
	return fields, nil
}

func decodeStrictString(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", fmt.Errorf("expected JSON string")
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", err
	}
	return s, nil
}

func decodeStrictBool(raw json.RawMessage) (bool, error) {
	if bytes.Equal(raw, []byte("true")) {
		return true, nil
	}
	if bytes.Equal(raw, []byte("false")) {
		return false, nil
	}
	return false, errors.New("expected JSON boolean")
}

func decodeStrictInt64(raw json.RawMessage) (int64, error) {
	if len(raw) == 0 || raw[0] == '"' {
		return 0, errors.New("expected JSON integer")
	}
	n, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("expected JSON integer: %w", err)
	}
	return n, nil
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(raw, []byte("null"))
}

func decodeIncomingMessage(data []byte) (incomingMessage, error) {
	fields, err := decodeObjectFields(data)
	if err != nil {
		return incomingMessage{}, err
	}
	verRaw, hasVer := fields["jsonrpc"]
	if !hasVer {
		return incomingMessage{}, errors.New("missing jsonrpc field")
	}
	ver, err := decodeStrictString(verRaw)
	if err != nil || ver != jsonrpcVersion {
		return incomingMessage{}, fmt.Errorf("unsupported jsonrpc version %q", string(verRaw))
	}

	var msg incomingMessage
	idRaw, hasID := fields["id"]
	if hasID {
		msg.idRaw = idRaw
	}
	resultRaw, hasResult := fields["result"]
	errRaw, hasError := fields["error"]
	methodRaw, hasMethod := fields["method"]

	if hasMethod && (hasResult || hasError) {
		return incomingMessage{}, errors.New("jsonrpc message cannot have both method and result/error")
	}
	if hasMethod {
		method, err := decodeStrictString(methodRaw)
		if err != nil {
			return incomingMessage{}, fmt.Errorf("invalid jsonrpc method: %w", err)
		}
		msg.method = method
		if p, ok := fields["params"]; ok {
			msg.params = p
		}
		return msg, nil
	}

	if hasResult && hasError {
		return incomingMessage{}, errors.New("jsonrpc response cannot have both result and error")
	}
	if !hasResult && !hasError {
		return incomingMessage{}, errors.New("jsonrpc message missing method, result, or error")
	}
	if !hasID {
		return incomingMessage{}, errors.New("jsonrpc response missing id")
	}
	msg.isResponse = true
	if hasResult {
		msg.hasResult = true
		msg.result = resultRaw
	}
	if hasError {
		rpcErr, err := decodeRPCError(errRaw)
		if err != nil {
			return incomingMessage{}, err
		}
		msg.hasError = true
		msg.rpcErr = rpcErr
	}
	return msg, nil
}

func decodeRPCError(raw json.RawMessage) (*RPCError, error) {
	if isJSONNull(raw) {
		return nil, errors.New("jsonrpc error must be an object")
	}
	fields, err := decodeObjectFields(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid jsonrpc error: %w", err)
	}
	codeRaw, ok := fields["code"]
	if !ok {
		return nil, errors.New("jsonrpc error missing code")
	}
	code, err := decodeStrictInt64(codeRaw)
	if err != nil {
		return nil, fmt.Errorf("invalid jsonrpc error code: %w", err)
	}
	msgRaw, ok := fields["message"]
	if !ok {
		return nil, errors.New("jsonrpc error missing message")
	}
	message, err := decodeStrictString(msgRaw)
	if err != nil {
		return nil, fmt.Errorf("invalid jsonrpc error message: %w", err)
	}
	out := &RPCError{Code: code, Message: message}
	if dataRaw, ok := fields["data"]; ok {
		out.Data = dataRaw
	}
	return out, nil
}

func matchRPCID(idRaw json.RawMessage, want int64) bool {
	if len(idRaw) == 0 || idRaw[0] == '"' || isJSONNull(idRaw) {
		return false
	}
	return string(idRaw) == strconv.FormatInt(want, 10)
}

func decodeInitializeResult(raw json.RawMessage) (initializeResult, error) {
	fields, err := decodeObjectFields(raw)
	if err != nil {
		return initializeResult{}, fmt.Errorf("invalid initialize result: %w", err)
	}
	var out initializeResult
	if pvRaw, ok := fields["protocolVersion"]; ok && !isJSONNull(pvRaw) {
		pv, err := decodeStrictString(pvRaw)
		if err != nil {
			return initializeResult{}, fmt.Errorf("invalid protocolVersion: %w", err)
		}
		out.ProtocolVersion = pv
	}
	return out, nil
}

func decodeCallToolResult(raw json.RawMessage) (*CallToolResult, error) {
	fields, err := decodeObjectFields(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid tools/call result: %w", err)
	}
	res := &CallToolResult{}
	if isErrRaw, ok := fields["isError"]; ok && !isJSONNull(isErrRaw) {
		b, err := decodeStrictBool(isErrRaw)
		if err != nil {
			return nil, fmt.Errorf("invalid isError: %w", err)
		}
		res.IsError = b
	}
	if scRaw, ok := fields["structuredContent"]; ok && !isJSONNull(scRaw) && len(scRaw) > 0 {
		res.StructuredContent = bytes.Clone(scRaw)
	}
	if contentRaw, ok := fields["content"]; ok && !isJSONNull(contentRaw) {
		texts, err := decodeContentTextParts(contentRaw)
		if err != nil {
			return nil, err
		}
		res.Text = texts
	}
	return res, nil
}

func decodeContentTextParts(raw json.RawMessage) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, errors.New("content must be a JSON array")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid content array: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, errors.New("content must be a JSON array")
	}
	var texts []string
	for dec.More() {
		var item json.RawMessage
		if err := dec.Decode(&item); err != nil {
			return nil, fmt.Errorf("invalid content element: %w", err)
		}
		if isJSONNull(bytes.TrimSpace(item)) {
			continue
		}
		fields, err := decodeObjectFields(item)
		if err != nil {
			return nil, fmt.Errorf("invalid content element: %w", err)
		}
		typeRaw, ok := fields["type"]
		if !ok {
			return nil, errors.New("content element missing type")
		}
		typ, err := decodeStrictString(typeRaw)
		if err != nil {
			return nil, fmt.Errorf("invalid content type: %w", err)
		}
		if typ != "text" {
			continue
		}
		textRaw, ok := fields["text"]
		if !ok || isJSONNull(textRaw) {
			texts = append(texts, "")
			continue
		}
		txt, err := decodeStrictString(textRaw)
		if err != nil {
			return nil, fmt.Errorf("invalid text content: %w", err)
		}
		texts = append(texts, txt)
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("unterminated content array: %w", err)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != ']' {
		return nil, errors.New("unterminated content array")
	}
	if extra, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("unexpected trailing content token %v", extra)
	}
	return texts, nil
}

func decodeLoggingMessage(raw json.RawMessage) (LoggingMessage, error) {
	if len(raw) == 0 || isJSONNull(raw) {
		return LoggingMessage{}, errors.New("missing logging message params")
	}
	fields, err := decodeObjectFields(raw)
	if err != nil {
		return LoggingMessage{}, fmt.Errorf("invalid logging message params: %w", err)
	}
	var out LoggingMessage
	if loggerRaw, ok := fields["logger"]; ok && !isJSONNull(loggerRaw) {
		s, err := decodeStrictString(loggerRaw)
		if err != nil {
			return LoggingMessage{}, fmt.Errorf("invalid logger field: %w", err)
		}
		out.Logger = s
	}
	if levelRaw, ok := fields["level"]; ok && !isJSONNull(levelRaw) {
		s, err := decodeStrictString(levelRaw)
		if err != nil {
			return LoggingMessage{}, fmt.Errorf("invalid level field: %w", err)
		}
		out.Level = s
	}
	if dataRaw, ok := fields["data"]; ok {
		out.Data = bytes.Clone(dataRaw)
	}
	return out, nil
}
