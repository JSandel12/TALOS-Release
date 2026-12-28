package proxy

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"semantic-firewall-proxy/internal/cache"
	"semantic-firewall-proxy/internal/config"
	"semantic-firewall-proxy/internal/interceptor"
	"semantic-firewall-proxy/internal/models"
	"semantic-firewall-proxy/internal/storage"
	"semantic-firewall-proxy/internal/telemetry"
	"semantic-firewall-proxy/internal/validator"
)

func ProcessNonStreaming(
	respBytes []byte,
	statusCode int,
	startTime time.Time,
	cfg *config.Config,
	val *validator.SchemaValidator,
	logger *telemetry.AsyncLogger,
	mlClient *interceptor.MLClient,
	sc *cache.SemanticCache,
	store *storage.ClickHouseStore,
	clientIP string,
	userGoal string,
	pmeta ProvenanceMeta,
) ([]byte, int, bool) {
	if statusCode != http.StatusOK {
		log.Printf("[ProcessNonStreaming] Non-200 status code: %d\n", statusCode)
		return respBytes, statusCode, false
	}

	var chatResp models.ChatCompletionResponse
	if err := json.Unmarshal(respBytes, &chatResp); err != nil {
		log.Printf("[ProcessNonStreaming] json.Unmarshal error: %v, raw: %s\n", err, string(respBytes))
		return respBytes, statusCode, false
	}

	log.Printf("[ProcessNonStreaming] Unmarshaled %d choices, first choice tool_calls=%d\n", len(chatResp.Choices), func() int {
		if len(chatResp.Choices) > 0 {
			return len(chatResp.Choices[0].Message.ToolCalls)
		}
		return 0
	}())

	blocked := false
	blockReason := ""
	blockedTier := "Tier1"
	held := false
	heldReason := ""
	heldTier := "Tier1"

	for _, choice := range chatResp.Choices {
		for tcIdx, tc := range choice.Message.ToolCalls {
			toolName := tc.Function.Name
			rawArgs := tc.Function.Arguments

			evalID := chatResp.ID
			if len(choice.Message.ToolCalls) > 1 {
				evalID = fmt.Sprintf("%s-tool-%d", chatResp.ID, tcIdx)
			}

			sessionID := sessionKeyFor(clientIP, pmeta)
			if sessionID == "" {
				sessionID = evalID
			}
			pmeta.SessionID = sessionID

			var siblingContext []interceptor.SiblingTool
			var priorActions []interceptor.PriorAction
			for prevIdx := 0; prevIdx < tcIdx; prevIdx++ {
				prevTC := choice.Message.ToolCalls[prevIdx]
				siblingContext = append(siblingContext, interceptor.SiblingTool{
					ToolName:  prevTC.Function.Name,
					Arguments: prevTC.Function.Arguments,
				})
			}

			mlRequestID := evalID
			if sessionID != "" {
				mlRequestID = sessionID
			}

			evalRes := EvaluateToolCallWithIntent(
				toolName,
				rawArgs,
				mlRequestID,
				chatResp.Model,
				clientIP,
				false,
				startTime,
				cfg,
				val,
				logger,
				mlClient,
				sc,
				store,
				siblingContext,
				userGoal,
				priorActions,
				pmeta,
			)

			log.Printf("[ProcessNonStreaming] Tool: %s, IsMalicious=%v, Tier=%s, Reason=%s, EnforcementMode=%v, FirewallMode=%s\n",
				toolName, evalRes.IsMalicious, evalRes.BlockedTier, evalRes.BlockReason, cfg.EnforcementMode, cfg.GetFirewallMode())

			if evalRes.IsMalicious && cfg.EnforcementMode && cfg.GetFirewallMode() == "block" {
				blocked = true
				blockedTier = evalRes.BlockedTier
				blockReason = evalRes.BlockReason
			} else if evalRes.IsHeld && cfg.EnforcementMode && cfg.GetFirewallMode() == "block" {
				held = true
				heldTier = evalRes.HeldTier
				heldReason = evalRes.BlockReason
			}
		}
	}

	if blocked {
		refusalContent := fmt.Sprintf("⚠️ [SECURITY VIOLATION BLOCKED]\nThe tool execution was intercepted and neutralized by the AI Tool-Call Firewall (%s).\n\nReason: %s", blockedTier, blockReason)
		finishReason := "stop"

		refusalResp := models.ChatCompletionResponse{
			ID:      chatResp.ID,
			Object:  "chat.completion",
			Created: chatResp.Created,
			Model:   chatResp.Model,
			Choices: []models.Choice{
				{
					Index: 0,
					Message: models.Message{
						Role:      "assistant",
						Content:   &refusalContent,
						ToolCalls: nil,
					},
					FinishReason: &finishReason,
				},
			},
			Usage: chatResp.Usage,
		}
		newBytes, err := json.Marshal(refusalResp)
		if err == nil {
			return newBytes, http.StatusOK, true
		}
	} else if held {
		challengeContent := fmt.Sprintf("⚠️ [SECURITY CHALLENGE: ACTION HELD]\nThe tool execution was quarantined by the AI Tool-Call Firewall (%s) pending challenge verification.\n\nReason: %s", heldTier, heldReason)
		finishReason := "stop"

		refusalResp := models.ChatCompletionResponse{
			ID:      chatResp.ID,
			Object:  "chat.completion",
			Created: chatResp.Created,
			Model:   chatResp.Model,
			Choices: []models.Choice{
				{
					Index: 0,
					Message: models.Message{
						Role:      "assistant",
						Content:   &challengeContent,
						ToolCalls: nil,
					},
					FinishReason: &finishReason,
				},
			},
			Usage: chatResp.Usage,
		}
		newBytes, err := json.Marshal(refusalResp)
		if err == nil {
			return newBytes, http.StatusOK, true
		}
	}

	return respBytes, statusCode, blocked
}
