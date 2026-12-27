package telegram

import (
	"strings"
	"testing"

	"github.com/johnuopini/secret-gate/internal/models"
)

func TestApprovalRequestFitsTelegramLimit(t *testing.T) {
	c, calls := recordingAPI(t)
	req := testRequest()
	req.SecretName = "batch"
	req.Reason = strings.Repeat("a long reason ", 400)
	for i := 0; i < 80; i++ {
		req.Secrets = append(req.Secrets, models.SecretRequest{
			SecretName: "secret-with-a-rather-long-name-" + strings.Repeat("x", 40),
			Vault:      "ProductionVault",
			Fields:     []string{"username", "password", "token", "private_key", "certificate"},
		})
	}

	if _, err := c.SendApprovalRequest(req, ""); err != nil {
		t.Fatalf("SendApprovalRequest: %v", err)
	}
	if len(*calls) != 1 {
		t.Fatalf("sent %d messages, want 1", len(*calls))
	}
	text := (*calls)[0].Body["text"].(string)
	if len(text) > 4096 {
		t.Fatalf("approval message is %d bytes, Telegram allows 4096", len(text))
	}
	if !strings.Contains(text, "more secret") {
		t.Fatalf("truncated list does not say how many secrets were left out")
	}
}
