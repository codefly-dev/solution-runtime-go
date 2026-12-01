package solution

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// --- operations offered as MCP tools ---
//
// An operation is already the one declaration of a route: what is served, what
// is published, what a call must hold, and — when it is a read the owner named
// (Operation.Tool) — the Runnable a harness is offered as a tool. Operation.MCP
// offers that same tool on the solution's own MCP server, so an agent client
// that speaks MCP is offered exactly the operations the owner selected and no
// other: the selection is per operation, in the solution, and nothing central
// lists it.
//
// The tool is the route, called in process. A call builds the request the
// operation's own handler reads and sends it through wrapRequest, the one
// function that serves the route: the authority's Check of the Work Context
// the MCP request carried, naming the OPERATION's route, so the operation's
// own delivered policy holds the call exactly as it holds the page's. The MCP
// route's policy was already checked by mcpViewer; an offered tool therefore
// needs both, and can never be reached with less than its route requires.

// mcpBodyArgument is the tool argument that carries the operation's JSON
// request body.
const mcpBodyArgument = "body"

// validateMCPOffer reports an operation that asks to be an MCP tool and cannot
// be one. What makes a read a tool at all is already held where Tool is.
func (o Operation) validateMCPOffer() error {
	if !o.MCP {
		return nil
	}
	switch {
	case o.Tool == "":
		return fmt.Errorf("operation %s %s is offered on the MCP server and names no tool: Tool is the name a model calls it by, and what makes it a tool at all (a read, not excluded, not a stream)", o.verb(), o.Path)
	case strings.ContainsAny(o.Path, "{}") || strings.HasSuffix(o.Path, "/"):
		return fmt.Errorf("operation %s %s is offered on the MCP server and its path is a pattern: a tool calls one route, and nothing here says which path a model's arguments would name", o.verb(), o.Path)
	}
	for _, query := range o.Query {
		if query.Name == mcpBodyArgument && o.Request != nil {
			return fmt.Errorf("operation %s %s is offered on the MCP server with a query parameter named %q and a request body: the tool carries the body under that argument", o.verb(), o.Path, mcpBodyArgument)
		}
	}
	return nil
}

// mcpOffered is the declared operations that are offered as MCP tools.
func (s *Server) mcpOffered() []Operation {
	var offered []Operation
	for _, op := range s.operations {
		if op.MCP {
			offered = append(offered, op)
		}
	}
	return offered
}

// registerOperationTools adds each offered operation to srv as a tool, after
// the solution's own register ran. A name the solution already registered by
// hand is refused: the SDK replaces a tool of the same name without a word,
// and the solution would serve one of the two under a name it declared twice.
func (s *Server) registerOperationTools(srv *mcp.Server) error {
	offered := s.mcpOffered()
	if len(offered) == 0 {
		return nil
	}
	registered, err := registeredToolNames(srv)
	if err != nil {
		return fmt.Errorf("reading the tools ServeMCP registered: %w", err)
	}
	for _, op := range offered {
		if slices.Contains(registered, op.Tool) {
			return fmt.Errorf("operation %s %s offers the MCP tool %q, which ServeMCP's register also added: one name is one tool. Rename one, or drop the hand-written tool and let the operation be it", op.verb(), op.Path, op.Tool)
		}
		srv.AddTool(s.operationTool(op))
	}
	return nil
}

// registeredToolNames asks srv what it lists, over an in-memory session: the
// SDK has no other way to read a server's tools back.
func registeredToolNames(srv *mcp.Server) ([]string, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clientSide, serverSide := mcp.NewInMemoryTransports()
	serving, err := srv.Connect(ctx, serverSide, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = serving.Close() }()
	session, err := mcp.NewClient(&mcp.Implementation{Name: "solution-runtime", Version: "v0"}, nil).Connect(ctx, clientSide, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = session.Close() }()
	var names []string
	for tool, err := range session.Tools(ctx, nil) {
		if err != nil {
			// A server that registered no tool has no tools capability and
			// answers the listing with method-not-found: it lists nothing.
			if len(names) == 0 {
				return nil, nil
			}
			return nil, err
		}
		names = append(names, tool.Name)
	}
	return names, nil
}

// operationTool is op as an MCP tool: named and described as the operation
// already names and describes itself, taking its query parameters and its
// request body as arguments, and answered by the operation's own route.
func (s *Server) operationTool(op Operation) (*mcp.Tool, mcp.ToolHandler) {
	definitions := map[string]any{}
	properties := map[string]any{}
	required := []string{}
	for _, query := range op.Query {
		properties[query.Name] = map[string]any{"type": "string"}
		if query.Required {
			required = append(required, query.Name)
		}
	}
	if op.Request != nil {
		properties[mcpBodyArgument] = valueSchema(op.Request, definitions)
		required = append(required, mcpBodyArgument)
	}
	schema := map[string]any{
		"type":                 "object",
		"properties":           properties,
		"required":             required,
		"additionalProperties": false,
	}
	if len(definitions) > 0 {
		schema["definitions"] = definitions
	}
	tool := &mcp.Tool{
		Name:        op.Tool,
		Description: op.Summary + "\n\n" + op.Behavior,
		InputSchema: schema,
		// Only a read is ever named a tool (Operation.validate).
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}
	serve := s.wrapRequest(op.verb()+" "+servedRoute(op.Path), op.requestHandler())
	return tool, func(ctx context.Context, call *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		request, refusal := operationRequest(ctx, op, call)
		if refusal != "" {
			return toolError(refusal), nil
		}
		answer := &toolResponse{header: http.Header{}, status: http.StatusOK}
		serve(answer, request)
		body := bytes.TrimSpace(answer.body.Bytes())
		if answer.status >= http.StatusBadRequest {
			// The route's own refusal, already worded for a caller
			// (writeRefusal): the same text the page would be shown.
			var refused struct {
				Error string `json:"error"`
			}
			if json.Unmarshal(body, &refused) == nil && refused.Error != "" {
				return toolError(refused.Error), nil
			}
			return toolError(fmt.Sprintf("the operation answered %d", answer.status)), nil
		}
		result := &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(body)}}}
		// Structured content is an object by the protocol; an operation that
		// answers a list or a scalar is read from the text.
		if len(body) > 0 && body[0] == '{' {
			result.StructuredContent = json.RawMessage(body)
		}
		return result, nil
	}
}

// operationRequest is the HTTP request op's handler reads, built from a tool
// call's arguments, or why the arguments cannot be one. The Work Context is
// the one the MCP request carried, never an argument: arguments are written by
// the model.
func operationRequest(ctx context.Context, op Operation, call *mcp.CallToolRequest) (*http.Request, string) {
	arguments := map[string]json.RawMessage{}
	if call.Params != nil && len(call.Params.Arguments) > 0 {
		if err := json.Unmarshal(call.Params.Arguments, &arguments); err != nil {
			return nil, "the arguments are not a JSON object"
		}
	}
	query := url.Values{}
	for _, parameter := range op.Query {
		raw, given := arguments[parameter.Name]
		delete(arguments, parameter.Name)
		if !given || string(raw) == "null" {
			if parameter.Required {
				return nil, fmt.Sprintf("the argument %q is required", parameter.Name)
			}
			continue
		}
		var text string
		if err := json.Unmarshal(raw, &text); err != nil {
			return nil, fmt.Sprintf("the argument %q is a string", parameter.Name)
		}
		query.Set(parameter.Name, text)
	}
	var body []byte
	if op.Request != nil {
		raw, given := arguments[mcpBodyArgument]
		delete(arguments, mcpBodyArgument)
		if !given {
			return nil, fmt.Sprintf("the argument %q is required: it is the operation's request body", mcpBodyArgument)
		}
		body = raw
	}
	for name := range arguments {
		return nil, fmt.Sprintf("%q is not an argument of this tool", name)
	}
	target := op.Path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	request, err := http.NewRequestWithContext(ctx, op.verb(), target, bytes.NewReader(body))
	if err != nil {
		return nil, "the arguments do not form a request"
	}
	if body != nil {
		request.Header.Set("content-type", "application/json")
	}
	if extra := call.GetExtra(); extra != nil && extra.Header != nil {
		request.Header.Set(WorkContextHeader, extra.Header.Get(WorkContextHeader))
	}
	return request, ""
}

func toolError(message string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: message}}}
}

// toolResponse receives what the operation's route writes, in process.
type toolResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *toolResponse) Header() http.Header         { return r.header }
func (r *toolResponse) WriteHeader(status int)      { r.status = status }
func (r *toolResponse) Write(b []byte) (int, error) { return r.body.Write(b) }
