package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const agentServiceTokenPrefix = "msa_"

type AgentServiceClaims struct {
	jwt.RegisteredClaims
	AgentID     string `json:"agent_id"`
	RuntimeID   string `json:"runtime_id"`
	WorkspaceID string `json:"workspace_id"`
}

func agentServiceSigningKey() []byte {
	key := hmac.New(sha256.New, JWTSecret())
	key.Write([]byte("multica:agent-service:v1"))
	return key.Sum(nil)
}

func MintAgentServiceToken(userID, agentID, runtimeID, workspaceID string) (string, time.Time, error) {
	expiresAt := time.Now().UTC().Add(5 * time.Minute).Truncate(time.Second)
	claims := AgentServiceClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID,
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
		AgentID: agentID, RuntimeID: runtimeID, WorkspaceID: workspaceID,
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(agentServiceSigningKey())
	return agentServiceTokenPrefix + token, expiresAt, err
}

func ParseAgentServiceToken(raw string) (AgentServiceClaims, error) {
	var claims AgentServiceClaims
	token, ok := strings.CutPrefix(raw, agentServiceTokenPrefix)
	if !ok {
		return claims, jwt.ErrTokenMalformed
	}
	_, err := jwt.ParseWithClaims(token, &claims, func(_ *jwt.Token) (any, error) {
		return agentServiceSigningKey(), nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithExpirationRequired())
	return claims, err
}
