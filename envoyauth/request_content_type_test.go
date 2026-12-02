package envoyauth

import (
	"encoding/base64"
	"reflect"
	"testing"

	internal_util "github.com/open-policy-agent/opa-envoy-plugin/internal/util"
	"github.com/open-policy-agent/opa/v1/logging"
)

// TestGetParsedBodyContentTypeSelection verifies that the body parser is selected from the
// media type of the Content-Type header (RFC 9110 section 8.3.1: case-insensitive, parameters
// are not part of the type), and not from substrings of the raw header value (GHSA-wp99-2rc5-377j regression guard).
func TestGetParsedBodyContentTypeSelection(t *testing.T) {
	protoSet, err := internal_util.ReadProtoSet("../test/files/combined.pb")
	if err != nil {
		t.Fatalf("read protoset: %v", err)
	}

	const (
		jsonBody      = `{"action":"delete"}`
		formBody      = "action=delete"
		multipartBody = "--foo\r\nContent-Disposition: form-data; name=\"action\"\r\n\r\ndelete\r\n--foo--\r\n"
	)
	// gRPC frame holding book.AuthorRequest{author: "John"}
	grpcBody, err := base64.StdEncoding.DecodeString("AAAAAAYKBEpvaG4=")
	if err != nil {
		t.Fatal(err)
	}

	wantJSON := map[string]any{"action": "delete"}
	wantForm := map[string][]string{"action": {"delete"}}
	wantMultipart := map[string][]any{"action": {"delete"}}
	wantGRPC := map[string]any{"author": "John"}

	multipartWithPart := func(partContentType string) string {
		return "--foo\r\nContent-Disposition: form-data; name=\"obj\"\r\nContent-Type: " + partContentType +
			"\r\n\r\n{\"n\":\"v\"}\r\n--foo--\r\n"
	}
	wantMultipartPartJSON := map[string][]any{"obj": {map[string]any{"n": "v"}}}
	wantMultipartPartString := map[string][]any{"obj": {`{"n":"v"}`}}

	tests := map[string]struct {
		contentType string
		body        string
		rawBody     []byte
		path        []string
		want        any
		wantErr     bool
	}{
		// Controls: these pass before and after the fix in GHSA-wp99-2rc5-377j.
		"json":                       {contentType: "application/json", body: jsonBody, want: wantJSON},
		"json with charset":          {contentType: "application/json; charset=utf-8", body: jsonBody, want: wantJSON},
		"urlencoded":                 {contentType: "application/x-www-form-urlencoded", body: formBody, want: wantForm},
		"multipart":                  {contentType: "multipart/form-data; boundary=foo", body: multipartBody, want: wantMultipart},
		"grpc":                       {contentType: "application/grpc", rawBody: grpcBody, path: []string{"com.book.BookService", "GetBooksViaAuthor"}, want: wantGRPC},
		"text/plain is not parsed":   {contentType: "text/plain", body: jsonBody, want: nil},
		"unknown type not parsed":    {contentType: "application/octet-stream", body: jsonBody, want: nil},
		"multipart part json":        {contentType: "multipart/form-data; boundary=foo", body: multipartWithPart("application/json"), want: wantMultipartPartJSON},
		"multipart part text":        {contentType: "multipart/form-data; boundary=foo", body: multipartWithPart("text/plain"), want: wantMultipartPartString},
		"multipart missing boundary": {contentType: "multipart/form-data", body: multipartBody, wantErr: true},
		"multipart empty boundary":   {contentType: `multipart/form-data; boundary=""`, body: multipartBody, wantErr: true},

		// Variant 1: media types are case-insensitive.
		"json mixed case":                 {contentType: "Application/JSON", body: jsonBody, want: wantJSON},
		"json mixed case params":          {contentType: "Application/JSON; Charset=UTF-8", body: jsonBody, want: wantJSON},
		"urlencoded mixed case":           {contentType: "Application/X-WWW-Form-Urlencoded", body: formBody, want: wantForm},
		"multipart mixed case":            {contentType: "Multipart/Form-Data; boundary=foo", body: multipartBody, want: wantMultipart},
		"multipart mixed case param name": {contentType: "multipart/form-data; Boundary=foo", body: multipartBody, want: wantMultipart},
		"grpc mixed case":                 {contentType: "Application/GRPC", rawBody: grpcBody, path: []string{"com.book.BookService", "GetBooksViaAuthor"}, want: wantGRPC},

		// Variant 3: structured syntax suffix +json (RFC 6839).
		"json problem+json":       {contentType: "application/problem+json", body: jsonBody, want: wantJSON},
		"json vnd.api+json mixed": {contentType: "Application/Vnd.Api+JSON", body: jsonBody, want: wantJSON},
		"json +json invalid body": {contentType: "application/problem+json", body: `{"action":`, wantErr: true},
		// The suffix is what follows the last "+" (RFC 6838 section 4.2.8).
		"json multiple suffixes":    {contentType: "application/problem+xml+json", body: jsonBody, want: wantJSON},
		"json suffix with xml body": {contentType: "application/xml+json", body: "<action>delete</action>", wantErr: true},
		"plus-json lookalike":       {contentType: "application/jsonx", body: jsonBody, want: nil},
		"json-seq is not json":      {contentType: "application/json-seq", body: jsonBody, want: nil},
		"json not as suffix":        {contentType: "application/json+xml", body: jsonBody, want: nil},

		// Variant 2: a media type inside a parameter must not select the parser.
		"urlencoded with json param":       {contentType: "application/x-www-form-urlencoded; x=\"application/json\"", body: formBody, want: wantForm},
		"multipart with json param":        {contentType: "multipart/form-data; boundary=foo; y=\"application/json\"", body: multipartBody, want: wantMultipart},
		"text/plain with json param":       {contentType: "text/plain; x=\"application/json\"", body: jsonBody, want: nil},
		"text/plain with urlencoded param": {contentType: "text/plain; x=\"application/x-www-form-urlencoded\"", body: formBody, want: nil},
		"json with multipart param":        {contentType: "application/json; x=\"multipart/form-data\"", body: jsonBody, want: wantJSON},
		"urlencoded with grpc param":       {contentType: "application/x-www-form-urlencoded; x=\"application/grpc\"", body: formBody, want: wantForm},
		"urlencoded polyglot is form":      {contentType: "application/x-www-form-urlencoded; x=\"application/json\"", body: `{"a":"x&action=delete&b=","c":"y"}`, want: map[string][]string{`{"a":"x`: {""}, "action": {"delete"}, "b": {`","c":"y"}`}}},

		// An unquoted parameter value may not contain "/" (RFC 9110 section 5.6.6). Lenient
		// backends accept it, so such headers are rejected instead of guessing.
		"unquoted param: urlencoded with json": {contentType: "application/x-www-form-urlencoded; x=application/json", body: `{"a":"x&action=delete&b=","c":"y"}`, wantErr: true},
		"unquoted param: multipart with json":  {contentType: "multipart/form-data; boundary=foo; y=application/json", body: multipartBody, wantErr: true},
		"unquoted param: text/plain with json": {contentType: "text/plain; x=application/json", body: jsonBody, wantErr: true},
		"unquoted param: json with multipart":  {contentType: "application/json; x=multipart/form-data", body: jsonBody, wantErr: true},
		"unquoted param: urlencoded with grpc": {contentType: "application/x-www-form-urlencoded; x=application/grpc", body: formBody, wantErr: true},

		// Variant 4: multipart part type follows the same rules.
		"multipart part json mixed case":  {contentType: "multipart/form-data; boundary=foo", body: multipartWithPart("Application/JSON"), want: wantMultipartPartJSON},
		"multipart part problem+json":     {contentType: "multipart/form-data; boundary=foo", body: multipartWithPart("application/problem+json"), want: wantMultipartPartJSON},
		"multipart part json with params": {contentType: "multipart/form-data; boundary=foo", body: multipartWithPart("application/json; charset=utf-8"), want: wantMultipartPartJSON},
		"multipart part text json param":  {contentType: "multipart/form-data; boundary=foo", body: multipartWithPart("text/plain; x=application/json"), want: wantMultipartPartString},

		// gRPC: only protobuf payloads are decoded.
		"grpc+proto":      {contentType: "application/grpc+proto", rawBody: grpcBody, path: []string{"com.book.BookService", "GetBooksViaAuthor"}, want: wantGRPC},
		"grpc+json":       {contentType: "application/grpc+json", rawBody: grpcBody, path: []string{"com.book.BookService", "GetBooksViaAuthor"}, want: nil},
		"grpc-web":        {contentType: "application/grpc-web", rawBody: grpcBody, path: []string{"com.book.BookService", "GetBooksViaAuthor"}, want: nil},
		"grpc-web+proto":  {contentType: "application/grpc-web+proto", rawBody: grpcBody, path: []string{"com.book.BookService", "GetBooksViaAuthor"}, want: nil},
		"grpc param only": {contentType: "text/plain; x=\"application/grpc\"", rawBody: grpcBody, path: []string{"com.book.BookService", "GetBooksViaAuthor"}, want: nil},

		// Multiple Content-Type headers are joined with "," by Envoy: fail the request.
		"duplicate header":                 {contentType: "application/json, text/plain", body: jsonBody, wantErr: true},
		"duplicate header reversed":        {contentType: "text/plain, application/json", body: jsonBody, wantErr: true},
		"duplicate header, same type":      {contentType: "application/json, application/json", body: jsonBody, wantErr: true},
		"duplicate header, unparsed types": {contentType: "text/plain, text/html", body: jsonBody, wantErr: true},

		// Malformed Content-Type: fail the request.
		"malformed empty param":      {contentType: "application/json; ;", body: jsonBody, wantErr: true},
		"malformed param no value":   {contentType: "application/json; charset", body: jsonBody, wantErr: true},
		"malformed text/plain":       {contentType: "text/plain; ;", body: jsonBody, wantErr: true},
		"malformed only separator":   {contentType: ";;", body: jsonBody, wantErr: true},
		"malformed urlencoded param": {contentType: "application/x-www-form-urlencoded; =x", body: formBody, wantErr: true},
		"malformed multipart":        {contentType: "multipart/form-data; boundary", body: multipartBody, wantErr: true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			headers := map[string]string{"content-type": tc.contentType}
			got, truncated, err := getParsedBody(logging.NewNoOpLogger(), headers, tc.body, tc.rawBody, tc.path, protoSet)

			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got none (parsed body: %v)", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if truncated {
				t.Fatal("unexpected truncated body")
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("expected parsed body: %#v, got: %#v", tc.want, got)
			}
		})
	}
}
