package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/model"
)

const maxMCPArtifactBytes = 1 << 20 // 1 MiB inline base64 cap for JSON-RPC text responses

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
					{"name": "fleet_get_artifact", "description": "Retrieve task artifact metadata and optional base64 payload (capped at 1 MiB) by task_id and filename."},
					{"name": "fleet_create_canary_rollout", "description": "Create and start a signed Ring 0->1->2 canary binary rollout."},
					{"name": "fleet_get_canary_rollout", "description": "Get state and current ring for a canary rollout by rollout_id."},
					{"name": "fleet_evaluate_canary_rollout", "description": "Evaluate bake-window node lease health for an active canary rollout (may promote or roll back)."},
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
			s.recordAudit(ctx, a, "update_node_config", args.NodeID, "DENIED", map[string]any{
				"source": "mcp",
				"reason": err.Error(),
			})
			return map[string]any{"error": err.Error()}, true
		}
		s.recordAudit(ctx, a, "update_node_config", args.NodeID, "ALLOWED", map[string]any{
			"source":              "mcp",
			"chrome_profile_dir":  updated.ChromeProfileDir,
			"chrome_download_dir": updated.ChromeDownloadDir,
			"group_name":          updated.GroupName,
		})
		return updated, false

	case "fleet_get_artifact":
		var args struct {
			TaskID         string `json:"task_id"`
			Filename       string `json:"filename"`
			IncludeContent bool   `json:"include_content,omitempty"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil || args.TaskID == "" || args.Filename == "" {
			return map[string]any{"error": "BAD_REQUEST", "message": "task_id and filename are required"}, true
		}
		art, data, status, errPayload := s.lookupAndReadArtifact(ctx, a, args.TaskID, args.Filename, args.IncludeContent)
		if status >= 400 {
			return errPayload, true
		}
		out := map[string]any{
			"artifact":      art,
			"download_path": fmt.Sprintf("/api/v1/tasks/%s/artifacts/%s", art.TaskID, art.Filename),
		}
		if args.IncludeContent {
			if len(data) > maxMCPArtifactBytes {
				out["content_truncated"] = true
				out["error"] = "ARTIFACT_TOO_LARGE_FOR_MCP"
				out["message"] = fmt.Sprintf("artifact exceeds %d byte MCP inline cap; fetch via REST download_path", maxMCPArtifactBytes)
				return out, true
			}
			out["content_base64"] = base64.StdEncoding.EncodeToString(data)
		}
		return out, false

	case "fleet_create_canary_rollout":
		var req createCanaryRolloutRequest
		if err := json.Unmarshal(params.Arguments, &req); err != nil {
			return map[string]any{"error": "BAD_REQUEST", "message": "invalid arguments for fleet_create_canary_rollout"}, true
		}
		status, payload := s.createCanaryRollout(ctx, a, req)
		return payload, status >= 400

	case "fleet_get_canary_rollout":
		var args struct {
			RolloutID string `json:"rollout_id"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil || args.RolloutID == "" {
			return map[string]any{"error": "BAD_REQUEST", "message": "rollout_id is required"}, true
		}
		status, payload := s.getCanaryRollout(ctx, args.RolloutID)
		return payload, status >= 400

	case "fleet_evaluate_canary_rollout":
		var args struct {
			RolloutID string `json:"rollout_id"`
			evaluateCanaryRequest
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil || args.RolloutID == "" {
			return map[string]any{"error": "BAD_REQUEST", "message": "rollout_id and health are required"}, true
		}
		status, payload := s.evaluateCanaryRollout(ctx, a, args.RolloutID, args.evaluateCanaryRequest)
		return payload, status >= 400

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
