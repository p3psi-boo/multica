package middleware

import (
	"errors"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/multica-ai/multica/server/internal/auth"
	"github.com/multica-ai/multica/server/internal/util"
	db "github.com/multica-ai/multica/server/pkg/db/generated"
)

const AgentServiceActorSource = "agent_service_token"

func IsAgentCredential(r *http.Request) bool {
	source := r.Header.Get("X-Actor-Source")
	return source == "task_token" || source == AgentServiceActorSource
}

func AgentServiceBindingMatches(agent db.Agent, runtime db.AgentRuntime) bool {
	return runtime.OwnerID.Valid && runtime.Status == "online" &&
		agent.OwnerID == runtime.OwnerID && agent.WorkspaceID == runtime.WorkspaceID &&
		agent.RuntimeID == runtime.ID && !agent.ArchivedAt.Valid
}

func AgentServiceAuth(queries *db.Queries) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			unauthorized := func() {
				w.Header().Set("WWW-Authenticate", "Bearer")
				writeError(w, http.StatusUnauthorized, "Unauthorized")
			}
			raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok {
				unauthorized()
				return
			}
			claims, err := auth.ParseAgentServiceToken(raw)
			if err != nil {
				unauthorized()
				return
			}
			agentID, agentErr := util.ParseUUID(claims.AgentID)
			runtimeID, runtimeErr := util.ParseUUID(claims.RuntimeID)
			if agentErr != nil || runtimeErr != nil {
				unauthorized()
				return
			}
			agent, err := queries.GetAgent(r.Context(), agentID)
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					unauthorized()
				} else {
					writeError(w, http.StatusServiceUnavailable, "agent authorization unavailable")
				}
				return
			}
			runtime, err := queries.GetAgentRuntime(r.Context(), runtimeID)
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					unauthorized()
				} else {
					writeError(w, http.StatusServiceUnavailable, "agent authorization unavailable")
				}
				return
			}
			if !AgentServiceBindingMatches(agent, runtime) ||
				claims.Subject != uuidToString(runtime.OwnerID) ||
				claims.WorkspaceID != uuidToString(runtime.WorkspaceID) {
				unauthorized()
				return
			}
			if rejectTemporarilyDisabledUser(w, r, claims.Subject, "", AgentServiceActorSource) ||
				CheckAgentWorkspaceTarget(w, r, queries, claims.WorkspaceID) {
				return
			}
			r.Header.Set("X-User-ID", claims.Subject)
			r.Header.Del("X-User-Email")
			r.Header.Set("X-Agent-ID", claims.AgentID)
			r.Header.Del("X-Task-ID")
			r.Header.Set("X-Workspace-ID", claims.WorkspaceID)
			r.Header.Set("X-Actor-Source", AgentServiceActorSource)
			next.ServeHTTP(w, r)
		})
	}
}
