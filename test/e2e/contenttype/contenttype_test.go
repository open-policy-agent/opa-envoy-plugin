// Package contenttype contains regression tests for GHSA-wp99-2rc5-377j: the
// request body parser must be selected from the media type of the Content-Type
// header, so that a client cannot hide a body from, or show a different body
// to, the policy while the backend still processes it.
package contenttype

import (
	"log"
	"os"
	"testing"

	ext_authz "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/open-policy-agent/opa-envoy-plugin/test/e2e"
	"google.golang.org/genproto/googleapis/rpc/code"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

const (
	denyListAddr  = "localhost:9192"
	allowListAddr = "localhost:9193"

	// Deny-list on body content, allowed unless a deny rule matches.
	denyListPolicy = `package envoy.authz

default allow := false

allow if count(deny) == 0

deny contains "Illegal delete action" if input.parsed_body.action == "delete"

# url-encoded and multipart bodies are parsed into arrays of values
deny contains "Illegal delete action" if "delete" in input.parsed_body.action
`

	// Fail-closed allow-list: a missing parsed_body is denied.
	allowListPolicy = `package envoy.authz

default allow := false

allow if input.parsed_body.action == "read"

allow if "read" in input.parsed_body.action
`
)

func TestMain(m *testing.M) {
	for addr, policy := range map[string]string{denyListAddr: denyListPolicy, allowListAddr: allowListPolicy} {
		if _, err := e2e.TestAuthzServerWithWithOpts(policy, "envoy/authz/allow", addr); err != nil {
			log.Fatal(err)
		}
	}
	os.Exit(m.Run())
}

func multipartBody(name, value string) string {
	return "--foo\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n--foo--\r\n"
}

func TestContentTypeBodyParsing(t *testing.T) {
	const (
		jsonDelete = `{"action":"delete"}`
		jsonRead   = `{"action":"read"}`
	)

	allowed := int32(code.Code_OK)
	denied := int32(code.Code_PERMISSION_DENIED)

	tests := map[string]struct {
		addr        string
		contentType string
		body        string
		wantCode    int32
		// wantHTTP is the HTTP status of the denied response, 0 means the request must be decided by the policy, not rejected as invalid.
		wantHTTP typev3.StatusCode
	}{
		// deny-list policy
		"deny-list/json delete":          {denyListAddr, "application/json", jsonDelete, denied, 0},
		"deny-list/json read":            {denyListAddr, "application/json", jsonRead, allowed, 0},
		"deny-list/json mixed case":      {denyListAddr, "Application/JSON", jsonDelete, denied, 0},
		"deny-list/form delete":          {denyListAddr, "application/x-www-form-urlencoded", "action=delete", denied, 0},
		"deny-list/form mixed case":      {denyListAddr, "Application/X-WWW-Form-Urlencoded", "action=delete", denied, 0},
		"deny-list/multipart delete":     {denyListAddr, "multipart/form-data; boundary=foo", multipartBody("action", "delete"), denied, 0},
		"deny-list/multipart mixed case": {denyListAddr, "Multipart/Form-Data; boundary=foo", multipartBody("action", "delete"), denied, 0},
		"deny-list/problem+json":         {denyListAddr, "application/problem+json", jsonDelete, denied, 0},
		"deny-list/vnd.api+json mixed":   {denyListAddr, "Application/Vnd.Api+JSON", jsonDelete, denied, 0},
		"deny-list/problem+json read":    {denyListAddr, "application/problem+json", jsonRead, allowed, 0},

		// quoted parameter values are valid: the parameter text must not select the parser
		"deny-list/quoted param injection":     {denyListAddr, `application/x-www-form-urlencoded; x="application/json"`, `{"a":"x&action=delete&b=","c":"y"}`, denied, 0},
		"deny-list/quoted multipart injection": {denyListAddr, `multipart/form-data; boundary=foo; y="application/json"`, multipartBody("action", "delete"), denied, 0},

		// allow-list policy
		"allow-list/json read":            {allowListAddr, "application/json", jsonRead, allowed, 0},
		"allow-list/json mixed case read": {allowListAddr, "Application/JSON", jsonRead, allowed, 0},
		"allow-list/json mixed case":      {allowListAddr, "Application/JSON", jsonDelete, denied, 0},

		"allow-list/quoted param injection": {allowListAddr, `application/x-www-form-urlencoded; x="application/json"`, `{"action":"read","x":"&action=delete&y="}`, denied, 0},

		// unquoted parameter values containing "/" are malformed: rejected as invalid requests
		"unquoted param injection":            {denyListAddr, "application/x-www-form-urlencoded; x=application/json", `{"a":"x&action=delete&b=","c":"y"}`, denied, typev3.StatusCode_BadRequest},
		"unquoted multipart injection":        {denyListAddr, "multipart/form-data; boundary=foo; y=application/json", multipartBody("action", "delete"), denied, typev3.StatusCode_BadRequest},
		"allow-list/unquoted param injection": {allowListAddr, "application/x-www-form-urlencoded; x=application/json", `{"action":"read","x":"&action=delete&y="}`, denied, typev3.StatusCode_BadRequest},

		// request errors (denied before policy evaluation, 400 Bad Request)
		"duplicate content-type":      {denyListAddr, "application/json, text/plain", jsonRead, denied, typev3.StatusCode_BadRequest},
		"malformed content-type":      {denyListAddr, "application/json; ;", jsonRead, denied, typev3.StatusCode_BadRequest},
		"invalid +json body":          {denyListAddr, "application/problem+json", `{"action":`, denied, typev3.StatusCode_BadRequest},
		"allow-list/duplicate header": {allowListAddr, "application/json, text/plain", jsonRead, denied, typev3.StatusCode_BadRequest},
	}

	conns := map[string]ext_authz.AuthorizationClient{}
	for _, addr := range []string{denyListAddr, allowListAddr} {
		conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatalf("did not connect: %v", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		conns[addr] = ext_authz.NewAuthorizationClient(conn)
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			req := &ext_authz.CheckRequest{
				Attributes: &ext_authz.AttributeContext{
					Request: &ext_authz.AttributeContext_Request{
						Http: &ext_authz.AttributeContext_HttpRequest{
							Method:  "POST",
							Path:    "/api/v1/items",
							Headers: map[string]string{"content-type": tc.contentType},
							Body:    tc.body,
						},
					},
				},
			}
			resp, err := conns[tc.addr].Check(t.Context(), req)
			if err != nil {
				t.Fatalf("check: %v", err)
			}
			if resp.GetStatus().GetCode() != tc.wantCode {
				t.Fatalf("status code = %d, want %d (response: %v)", resp.GetStatus().GetCode(), tc.wantCode, resp)
			}
			got := resp.GetDeniedResponse().GetStatus().GetCode()
			switch {
			case tc.wantHTTP != 0 && got != tc.wantHTTP:
				t.Fatalf("denied HTTP status = %v, want %v (response: %v)", got, tc.wantHTTP, resp)
			case tc.wantHTTP == 0 && got == typev3.StatusCode_BadRequest:
				// A policy decision was expected, not a request error.
				t.Fatalf("request was rejected as invalid, want a policy decision (response: %v)", resp)
			}
		})
	}
}
