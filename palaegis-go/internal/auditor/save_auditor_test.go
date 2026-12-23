package auditor

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"palaegis/internal/config"
	"palaegis/internal/palrules"
)

func TestSaveAuditor_RealPSTSchema(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/player":
			players := []PSTPlayerSummary{
				{PlayerUId: "12345", Nickname: "TestUser", Level: 20},
			}
			_ = json.NewEncoder(w).Encode(players)
		case "/api/player/12345":
			detail := PSTPlayerDetail{
				PlayerUId: "12345",
				Nickname:  "TestUser",
				Level:     20,
				Items: map[string][]PSTContainerItem{
					"CommonContainerId": {
						{SlotIndex: 0, ItemId: "money", StackCount: 500000},
						{SlotIndex: 1, ItemId: "palsphere", StackCount: 200},
					},
				},
				Pals: []PSTPalData{
					{
						Type:       "Sheepball",
						Nickname:   "Lamby",
						Level:      15,
						Rank:       1,
						Skills:     []string{"Rare"},
						IsTower:    false,
					},
				},
			}
			_ = json.NewEncoder(w).Encode(detail)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cfg := &config.Config{}
	cfg.SaveAudit.PSTApiURL = server.URL
	cfg.SaveAudit.MoneyMaxCap = 500000000
	cfg.SaveAudit.MoneySurgeThreshold = 50000000
	cfg.SaveAudit.DogcoinSurgeThreshold = 10000
	cfg.SaveAudit.RapidItemIncreaseThreshold = 1000
	cfg.SaveAudit.MaxStackThreshold = 9999
	cfg.PalDefenderRules.PalRules.MaxLevel = 80
	cfg.PalDefenderRules.PalRules.MaxRank = 5
	cfg.PalDefenderRules.PalRules.MaxIV = 100
	cfg.PalDefenderRules.PalRules.MaxSoulUpgrade = 20

	ruleEngine := palrules.NewPalRuleEngine(cfg)
	var reportedViolations []string
	auditor := NewSaveAuditor(cfg, ruleEngine, func(rule, player, details string) {
		t.Logf("Violation reported: rule=%s player=%s details=%s", rule, player, details)
		reportedViolations = append(reportedViolations, rule)
	}, func(action, player, target, details string) {
		t.Logf("Quarantine reported: action=%s player=%s target=%s details=%s", action, player, target, details)
	})
	auditor.running = 1

	auditor.AuditNow()

	if auditor.LastScannedCount != 1 {
		t.Fatalf("expected 1 scanned player, got %d", auditor.LastScannedCount)
	}
	if auditor.LastAnomalies != 0 {
		t.Fatalf("expected 0 anomalies, got %d. Violations: %v", auditor.LastAnomalies, reportedViolations)
	}
	if auditor.LastStatus != "secure" {
		t.Fatalf("expected status secure, got %s", auditor.LastStatus)
	}
}
