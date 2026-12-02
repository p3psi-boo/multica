package handler

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/multica-ai/multica/server/internal/auth"
	"github.com/multica-ai/multica/server/internal/middleware"
)

func (h *Handler) MintAgentServiceToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	path := middleware.DaemonAuthPathFromContext(r.Context())
	if path != middleware.DaemonAuthPathPAT && path != middleware.DaemonAuthPathJWT {
		writeError(w, http.StatusForbidden, "a runtime owner credential is required")
		return
	}
	runtime, ok := h.requireDaemonRuntimeAccess(w, r, chi.URLParam(r, "runtimeId"))
	if !ok {
		return
	}
	if middleware.CheckAgentWorkspaceTarget(w, r, h.Queries, uuidToString(runtime.WorkspaceID)) {
		return
	}
	agentID, ok := parseUUIDOrBadRequest(w, chi.URLParam(r, "agentId"), "agent_id")
	if !ok {
		return
	}
	agent, err := h.Queries.GetAgent(r.Context(), agentID)
	if err != nil {
		if isNotFound(err) {
			writeError(w, http.StatusNotFound, "agent not found on this runtime")
		} else {
			writeError(w, http.StatusServiceUnavailable, "agent authorization unavailable")
		}
		return
	}
	if !middleware.AgentServiceBindingMatches(agent, runtime) {
		writeError(w, http.StatusNotFound, "agent not found on this runtime")
		return
	}
	token, expiresAt, err := auth.MintAgentServiceToken(
		uuidToString(runtime.OwnerID), uuidToString(agent.ID), uuidToString(runtime.ID), uuidToString(runtime.WorkspaceID),
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not sign the agent token")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"token": token, "expires_at": expiresAt.Format(time.RFC3339)})
}
