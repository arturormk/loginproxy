// Package jsonapi holds the strict JSON request and response handling
// shared by LoginProxy's local APIs (administrative and application).
package jsonapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
)

// MaxBody bounds request bodies; API requests are tiny.
const MaxBody = 64 << 10

// ErrorBody is the error response envelope.
type ErrorBody struct {
	Error struct {
		Code    string `json:"code"`
		Reason  string `json:"reason,omitempty"`
		Message string `json:"message"`
	} `json:"error"`
}

// Decode reads a single JSON object strictly: correct media type, bounded
// size, no unknown fields, nothing after the object.
func Decode(w http.ResponseWriter, r *http.Request, v any) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		WriteError(w, http.StatusUnsupportedMediaType, "invalid_request", "", "Content-Type must be application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			WriteError(w, http.StatusRequestEntityTooLarge, "invalid_request", "", "request body too large")
		} else {
			WriteError(w, http.StatusBadRequest, "invalid_request", "", "malformed JSON: "+jsonProblem(err))
		}
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		WriteError(w, http.StatusBadRequest, "invalid_request", "", "unexpected data after JSON object")
		return false
	}
	return true
}

// jsonProblem describes a decoding error without echoing request content,
// which may contain a password.
func jsonProblem(err error) string {
	var se *json.SyntaxError
	var te *json.UnmarshalTypeError
	switch {
	case errors.As(err, &se):
		return fmt.Sprintf("syntax error at offset %d", se.Offset)
	case errors.As(err, &te):
		return fmt.Sprintf("field %q has the wrong type", te.Field)
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected end of input"
	}
	// DisallowUnknownFields reports `json: unknown field "name"`; the field
	// name comes from the request but is not a secret value.
	return err.Error()
}

func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func WriteError(w http.ResponseWriter, status int, code, reason, message string) {
	var body ErrorBody
	body.Error.Code, body.Error.Reason, body.Error.Message = code, reason, message
	WriteJSON(w, status, body)
}
