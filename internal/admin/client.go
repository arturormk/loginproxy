package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"loginproxy/internal/realm"
)

// Client talks to the administrative API over its Unix socket.
type Client struct {
	socket string
	http   *http.Client
}

// NewClient returns a client for the API listening on socket.
func NewClient(socket string) *Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &Client{
		socket: socket,
		http: &http.Client{
			Timeout: 2 * time.Minute, // password hashing may queue behind logins
			Transport: &http.Transport{
				Proxy: nil,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return dialer.DialContext(ctx, "unix", socket)
				},
			},
		},
	}
}

// APIError is an error response from the API.
type APIError struct {
	Status  int
	Code    string
	Reason  string
	Message string
}

func (e *APIError) Error() string { return e.Message }

// ConnectError means the API could not be reached at all.
type ConnectError struct {
	Socket string
	Err    error
}

func (e *ConnectError) Error() string {
	return fmt.Sprintf("cannot reach the LoginProxy administrative API at %s: %v", e.Socket, e.Err)
}

func (e *ConnectError) Unwrap() error { return e.Err }

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://loginproxy-admin"+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		var oe *net.OpError
		if errors.As(err, &oe) && oe.Op == "dial" {
			return &ConnectError{Socket: c.socket, Err: oe.Err}
		}
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if err != nil {
		return err
	}
	if res.StatusCode >= 400 {
		var eb ErrorBody
		if json.Unmarshal(data, &eb) != nil || eb.Error.Code == "" {
			return &APIError{Status: res.StatusCode, Code: "unknown", Message: res.Status}
		}
		return &APIError{Status: res.StatusCode, Code: eb.Error.Code, Reason: eb.Error.Reason, Message: eb.Error.Message}
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

func usersPath(realmName string) string {
	return "/v1/realms/" + url.PathEscape(realmName) + "/users"
}

func userPath(realmName, id string) string {
	return usersPath(realmName) + "/" + url.PathEscape(id)
}

// Status returns the server version and realm names.
func (c *Client) Status(ctx context.Context) (StatusInfo, error) {
	var s StatusInfo
	err := c.do(ctx, http.MethodGet, "/v1/status", nil, &s)
	return s, err
}

// Realms lists realms with account counts.
func (c *Client) Realms(ctx context.Context) ([]RealmInfo, error) {
	var r realmsResponse
	err := c.do(ctx, http.MethodGet, "/v1/realms", nil, &r)
	return r.Realms, err
}

// Users lists the accounts of a realm.
func (c *Client) Users(ctx context.Context, realmName string) ([]realm.User, error) {
	var r usersResponse
	err := c.do(ctx, http.MethodGet, usersPath(realmName), nil, &r)
	return r.Users, err
}

// UserByName finds an account by username. A missing account is reported
// as an *APIError with code user_not_found.
func (c *Client) UserByName(ctx context.Context, realmName, username string) (realm.User, error) {
	var r usersResponse
	if err := c.do(ctx, http.MethodGet, usersPath(realmName)+"?username="+url.QueryEscape(username), nil, &r); err != nil {
		return realm.User{}, err
	}
	if len(r.Users) == 0 {
		return realm.User{}, &APIError{Status: http.StatusNotFound, Code: "user_not_found", Message: "no such user"}
	}
	return r.Users[0], nil
}

// User returns an account by UUID.
func (c *Client) User(ctx context.Context, realmName, id string) (realm.User, error) {
	var u realm.User
	err := c.do(ctx, http.MethodGet, userPath(realmName, id), nil, &u)
	return u, err
}

// CreateUser creates an account; a nil password creates one that cannot
// log in until a password is set.
func (c *Client) CreateUser(ctx context.Context, realmName, username string, password *string) (realm.User, error) {
	var u realm.User
	err := c.do(ctx, http.MethodPost, usersPath(realmName), CreateUserRequest{Username: username, Password: password}, &u)
	return u, err
}

// Rename changes an account's username.
func (c *Client) Rename(ctx context.Context, realmName, id, username string) (realm.User, error) {
	var u realm.User
	err := c.do(ctx, http.MethodPatch, userPath(realmName, id), PatchUserRequest{Username: &username}, &u)
	return u, err
}

// SetStatus enables or disables an account.
func (c *Client) SetStatus(ctx context.Context, realmName, id string, status realm.Status) (realm.User, error) {
	s := string(status)
	var u realm.User
	err := c.do(ctx, http.MethodPatch, userPath(realmName, id), PatchUserRequest{Status: &s}, &u)
	return u, err
}

// SetPassword resets an account's password.
func (c *Client) SetPassword(ctx context.Context, realmName, id, password string) (realm.User, error) {
	var u realm.User
	err := c.do(ctx, http.MethodPut, userPath(realmName, id)+"/password", PasswordRequest{Password: password}, &u)
	return u, err
}

// DeleteUser deletes an account permanently.
func (c *Client) DeleteUser(ctx context.Context, realmName, id string) error {
	return c.do(ctx, http.MethodDelete, userPath(realmName, id), nil, nil)
}
