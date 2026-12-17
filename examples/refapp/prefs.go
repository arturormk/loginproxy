package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"
)

// Session variables (docs/PROTOCOL.md, "Session variables"). Enable them
// for the application with session_variables: {enabled: true}.
const (
	headerSessionData    = "X-LoginProxy-Session-Data"
	headerSessionVersion = "X-LoginProxy-Session-Version"
	headerSessionPatch   = "X-LoginProxy-Session-Patch"
)

var prefKeyRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// prefs reports the session variables LoginProxy forwarded (GET), or sets
// them from form fields (POST /prefs, e.g. -d lang=es -d theme=): a field
// with a value sets the variable, an empty field deletes it.
func (a *app) prefs(w http.ResponseWriter, r *http.Request) {
	version := r.Header.Get(headerSessionVersion)
	if version == "" {
		writeJSON(w, http.StatusConflict, map[string]string{
			"error": "no session variables: sign in, and enable session_variables for this application"})
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed form"})
			return
		}
		patch := map[string]any{}
		for k := range r.PostForm {
			if !prefKeyRE.MatchString(k) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid variable name " + k})
				return
			}
			if v := r.PostForm.Get(k); v != "" {
				patch[k] = v
			} else {
				patch[k] = nil
			}
		}
		data, _ := json.Marshal(patch)
		w.Header().Set(headerSessionPatch, base64.RawURLEncoding.EncodeToString(data))
		// LoginProxy applies the patch before this response leaves, or
		// replaces the response with an error: "saved" is never a lie.
		writeJSON(w, http.StatusOK, map[string]any{"app": a.name, "patched": patch, "based_on_version": version})
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(r.Header.Get(headerSessionData))
	var vars map[string]any
	if err == nil {
		err = json.Unmarshal(raw, &vars)
	}
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "undecodable session data"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"app": a.name, "variables": vars, "version": version})
}
