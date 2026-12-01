package solution

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type findInput struct {
	Words []string `json:"words"`
}

// offered is a read the owner named and put on the MCP server.
func offered(method, path, tool string, handler RequestHandler) Operation {
	return Operation{Path: path, Method: method, Summary: "Find " + tool, Callers: "A reader of the page.", Behavior: "What was found.",
		Response: map[string]string{}, Policy: Requires("page.items", "read"), Tool: tool, MCP: true, RequestHandler: handler}
}

// offeringPage is a solution under the stand-in authority that offers ops on
// its MCP server beside whatever register adds, mounted as serve mounts it.
func offeringPage(t *testing.T, register func(*mcp.Server), ops ...Operation) (*httptest.Server, *interfaceAuthority) {
	t.Helper()
	s, stand := authorityServer(t)
	s.Operations(ops...).ServeMCP("page", "v1", AnyCheckedCaller(), register)
	mux := http.NewServeMux()
	if err := s.mountOperations(mux); err != nil {
		t.Fatal(err)
	}
	if err := s.mountMCP(mux); err != nil {
		t.Fatal(err)
	}
	page := httptest.NewServer(mux)
	t.Cleanup(page.Close)
	return page, stand
}

// An operation offered on the MCP server is listed there under its own tool
// name, beside what the solution registered by hand, and an operation that is
// not offered is not: the selection is the operation's own.
func TestOnlyTheOperationsOfferedAreMCPTools(t *testing.T) {
	answer := func(*http.Request, *Gateway) (any, error) { return map[string]string{}, nil }
	kept := offered("get", "/v1/page/drafts", "list_drafts", answer)
	kept.MCP = false
	page, _ := offeringPage(t, func(srv *mcp.Server) {
		mcp.AddTool(srv, &mcp.Tool{Name: "ask", Description: "asks"},
			func(context.Context, *mcp.CallToolRequest, askInput) (*mcp.CallToolResult, askOutput, error) {
				return nil, askOutput{}, nil
			})
	}, offered("get", "/v1/page/items", "list_items", answer), kept)
	session, err := connectMCP(t, page.URL, edgeContext)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range listed.Tools {
		names = append(names, tool.Name)
		if tool.Name == "list_items" && (tool.Annotations == nil || !tool.Annotations.ReadOnlyHint || !strings.Contains(tool.Description, "Find list_items")) {
			t.Errorf("the offered tool is described as %+v", tool)
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"ask", "list_items"}) {
		t.Fatalf("the server lists %v", names)
	}
}

// An offered tool is the operation's own route, called as the viewer: its
// query parameters and body are the arguments, its answer is the result, and
// the authority is asked about the operation's route as well as the MCP one.
func TestAnOfferedToolCallsItsOperationAsTheViewer(t *testing.T) {
	find := offered("post", "/v1/page/find", "find_items", func(r *http.Request, gw *Gateway) (any, error) {
		body, _ := io.ReadAll(r.Body)
		principals, err := gw.WorkContextPrincipals(r.Context())
		if err != nil {
			return nil, err
		}
		return map[string]string{"owner": principals.OwnerPrincipalID, "in": r.URL.Query().Get("in"), "body": string(body)}, nil
	})
	find.Query = []QueryParameter{{Name: "in", Required: true}, {Name: "limit"}}
	find.Request = findInput{}
	page, stand := offeringPage(t, nil, find)
	session, err := connectMCP(t, page.URL, edgeContext)
	if err != nil {
		t.Fatal(err)
	}
	result, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "find_items",
		Arguments: map[string]any{"in": "notes & more", "body": map[string]any{"words": []string{"a"}}}})
	if err != nil || result.IsError {
		t.Fatalf("tools/call: %v %+v", err, result)
	}
	out, _ := result.StructuredContent.(map[string]any)
	if out["owner"] != "person-1" || out["in"] != "notes & more" || out["body"] != `{"words":["a"]}` {
		t.Fatalf("the operation answered %v", result.StructuredContent)
	}
	var methods []string
	for _, check := range stand.checks() {
		methods = append(methods, check.GetMethod())
	}
	if !slices.Contains(methods, "POST /v1/page/mcp") || methods[len(methods)-1] != "POST /v1/page/find" {
		t.Fatalf("the authority was asked %v", methods)
	}

	for name, arguments := range map[string]map[string]any{
		"a required argument left out": {"body": map[string]any{}},
		"no body":                      {"in": "notes"},
		"an argument it does not take": {"in": "notes", "body": map[string]any{}, "viewer": "someone-else"},
	} {
		result, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "find_items", Arguments: arguments})
		if err == nil && !result.IsError {
			t.Errorf("%s: answered %+v", name, result)
		}
	}
}

// A call the MCP route admits is still held to the operation's own policy: a
// viewer whose context holds the MCP route and not the operation's runs no
// handler, and is told so as the route would tell them.
func TestAnOfferedToolIsHeldToItsOperationsPolicy(t *testing.T) {
	ran := 0
	page, stand := offeringPage(t, nil, offered("get", "/v1/page/items", "list_items", func(*http.Request, *Gateway) (any, error) {
		ran++
		return map[string]string{}, nil
	}))
	stand.mu.Lock()
	stand.held = []string{"POST /v1/page/mcp"}
	stand.mu.Unlock()
	session, err := connectMCP(t, page.URL, edgeContext)
	if err != nil {
		t.Fatal(err)
	}
	result, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_items", Arguments: map[string]any{}})
	if err != nil || !result.IsError {
		t.Fatalf("a call the operation's policy refuses answered %v %+v", err, result)
	}
	if ran != 0 {
		t.Fatalf("the handler ran %d times for a call its route's policy refuses", ran)
	}
}

// An operation that cannot be an MCP tool as declared refuses the boot, by
// name: no tool name, a path pattern, no MCP server to be on, or a name the
// solution also registered by hand.
func TestAnMCPOfferThatCannotBeServedRefusesTheBoot(t *testing.T) {
	answer := func(*http.Request, *Gateway) (any, error) { return map[string]string{}, nil }
	unnamed := offered("get", "/v1/page/items", "", answer)
	if err := unnamed.validate(); err == nil || !strings.Contains(err.Error(), "names no tool") {
		t.Errorf("an offer with no tool name: %v", err)
	}
	pattern := offered("get", "/v1/page/items/{id}", "read_item", answer)
	if err := pattern.validate(); err == nil || !strings.Contains(err.Error(), "pattern") {
		t.Errorf("an offer on a path pattern: %v", err)
	}
	clash := offered("get", "/v1/page/items", "list_items", answer)
	clash.Query, clash.Request = []QueryParameter{{Name: "body"}}, findInput{}
	if err := clash.validate(); err == nil {
		t.Error("an offer whose query parameter is named as the body argument was accepted")
	}

	unserved := New(Manifest{ID: "page"}).Operations(offered("get", "/v1/page/items", "list_items", answer))
	if _, err := unserved.operationTable(); err == nil || !strings.Contains(err.Error(), "ServeMCP") {
		t.Errorf("an offer with no MCP server: %v", err)
	}

	twice, _ := authorityServer(t)
	twice.Operations(offered("get", "/v1/page/items", "ask", answer)).ServeMCP("page", "v1", AnyCheckedCaller(), func(srv *mcp.Server) {
		mcp.AddTool(srv, &mcp.Tool{Name: "ask", Description: "asks"},
			func(context.Context, *mcp.CallToolRequest, askInput) (*mcp.CallToolResult, askOutput, error) {
				return nil, askOutput{}, nil
			})
	})
	if err := twice.mountMCP(http.NewServeMux()); err == nil || !strings.Contains(err.Error(), "one name is one tool") {
		t.Errorf("a tool name declared twice: %v", err)
	}

	// The offered operations are a whole surface: no register is needed.
	alone := New(Manifest{ID: "page"}).Operations(offered("get", "/v1/page/items", "list_items", answer)).ServeMCP("page", "v1", AnyCheckedCaller(), nil)
	if err := alone.validateMCPDeclaration(); err != nil {
		t.Errorf("offered operations with no register: %v", err)
	}
}
