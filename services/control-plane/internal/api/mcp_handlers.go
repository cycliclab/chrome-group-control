package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/model"
)

// --- Standalone Streamable HTTP MCP (/mcp) ---

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request, a actor) {
	var req mcpRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"jsonrpc": "2.0",
			"id":      nil,
			"error":   map[string]any{"code": -32700, "message": "parse error"},
		})
		return
	}

	switch req.Method {
	case "initialize":
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result": map[string]any{
				"protocolVersion": "2025-03-26",
				"serverInfo": map[string]any{
					"name":    "cgc-control-plane",
					"version": "2.0.0",
				},
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
			},
		})
	case "tools/list":
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result": map[string]any{
				"tools": []map[string]any{
					{"name": "fleet_list_nodes", "description": "List all registered browser nodes and their lease/status metadata."},
					{"name": "fleet_dispatch_task", "description": "Dispatch a task to one or more nodes (multi-node requires approved=true)."},
					{"name": "fleet_get_task", "description": "Retrieve task state, result, and uploaded artifacts by task_id."},
					{"name": "fleet_update_node_config", "description": "Update per-node jailed Chrome profile/download directories."},
					{"name": "fleet_get_settings", "description": "Read global fleet settings including controller-local mode."},
				},
			},
		})
	case "tools/call":
		var params mcpToolCallParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeMCPError(w, req.ID, -32602, "invalid tools/call params")
			return
		}
		res, isErr := s.executeMCPTool(r.Context(), a, params)
		textBytes, _ := json.Marshal(res)
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result": map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": string(textBytes)},
				},
				"isError": isErr,
			},
		})
	default:
		writeMCPError(w, req.ID, -32601, fmt.Sprintf("method not found: %s", req.Method))
	}
}

func (s *Server) executeMCPTool(ctx context.Context, a actor, params mcpToolCallParams) (any, bool) {
	switch params.Name {
	case "fleet_list_nodes":
		nodes, err := s.store.ListNodes(ctx)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return map[string]any{"nodes": nodes}, false

	case "fleet_get_settings":
		settings, err := s.store.GetSettings(ctx)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return settings, false

	case "fleet_get_task":
		var args struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil || args.TaskID == "" {
			return map[string]any{"error": "task_id is required"}, true
		}
		task, err := s.store.GetTask(ctx, args.TaskID)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		artifacts, _ := s.store.ListTaskArtifacts(ctx, args.TaskID)
		return map[string]any{"task": task, "artifacts": artifacts}, false

	case "fleet_dispatch_task":
		var req createTasksRequest
		if err := json.Unmarshal(params.Arguments, &req); err != nil {
			return map[string]any{"error": "invalid arguments for fleet_dispatch_task"}, true
		}
		status, payload := s.dispatchTasks(ctx, a, req)
		return payload, status >= 400

	case "fleet_update_node_config":
		var args struct {
			NodeID            string  `json:"node_id"`
			ChromeProfileDir  *string `json:"chrome_profile_dir,omitempty"`
			ChromeDownloadDir *string `json:"chrome_download_dir,omitempty"`
			GroupName         *string `json:"group_name,omitempty"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil || args.NodeID == "" {
			return map[string]any{"error": "node_id is required"}, true
		}
		updated, err := s.store.UpdateNodeConfig(ctx, args.NodeID, model.NodeConfigUpdate{
			ChromeProfileDir:  args.ChromeProfileDir,
			ChromeDownloadDir: args.ChromeDownloadDir,
			GroupName:         args.GroupName,
		})
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		return updated, false

	default:
		return map[string]any{"error": fmt.Sprintf("unknown tool: %s", params.Name)}, true
	}
}

func writeMCPError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	writeJSON(w, http.StatusOK, map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": code, "message": msg},
	})
}
