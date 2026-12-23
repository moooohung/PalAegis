package engine

import (
	"testing"
	"time"

	"palaegis/internal/config"
	"palaegis/internal/palrules"
	"palaegis/internal/restclient"
)

func TestMovementJitterAndGrace(t *testing.T) {
	cfg := config.DefaultConfig()
	strikesCalled := 0
	bansCalled := 0

	m := NewMovementEngine(cfg, func(p *PlayerTrackState, speed float64, strikes int) {
		strikesCalled++
	}, func(p *PlayerTrackState, reason string) {
		bansCalled++
	})

	// 1. Initial player registration (gets login grace)
	m.ProcessPlayers([]restclient.PlayerData{
		{UserID: "steam_123", Name: "Tester", LocationX: 0, LocationY: 0, LocationZ: 0},
	})
	if m.GetActiveCount() != 1 {
		t.Fatalf("Expected 1 active player, got %d", m.GetActiveCount())
	}

	state := m.GetPlayerState("steam_123")
	if state == nil {
		t.Fatal("Expected player state to exist")
	}

	// 2. Fast Travel jump (e.g. 50,000u = 500m)
	// Artificially expire initial login grace for test
	state.GraceUntil = time.Now().Add(-1 * time.Second)
	state.LastTime = time.Now().Add(-1 * time.Second)
	m.players["steam_123"] = state

	m.ProcessPlayers([]restclient.PlayerData{
		{UserID: "steam_123", Name: "Tester", LocationX: 50000, LocationY: 0, LocationZ: 0},
	})

	// Verify Fast Travel granted grace and did NOT issue a strike
	if strikesCalled != 0 {
		t.Errorf("Expected 0 strikes for Fast Travel, got %d", strikesCalled)
	}
	newState := m.GetPlayerState("steam_123")
	if !time.Now().Before(newState.GraceUntil) {
		t.Error("Expected GraceUntil to be in future after Fast Travel")
	}
}

func TestCombatDamageValidation(t *testing.T) {
	cfg := config.DefaultConfig()
	drops := 0
	bans := 0

	c := NewCombatEngine(cfg, func(rule, player, details string) {
		drops++
	}, func(player, reason string) {
		bans++
	})

	// 1. Normal damage (e.g. 5,000)
	if !c.ValidateDamage("steam_test", "npc_1", 5000) {
		t.Error("Expected normal damage to pass")
	}
	if drops != 0 {
		t.Errorf("Expected 0 drops, got %d", drops)
	}

	// 2. Extreme damage (> 3,000,000)
	if c.ValidateDamage("steam_test", "npc_2", 9999999) {
		t.Error("Expected extreme damage to be blocked")
	}
	if drops != 1 || bans != 1 {
		t.Errorf("Expected 1 drop and 1 ban, got drops=%d, bans=%d", drops, bans)
	}

	// 3. Negative damage (< 0)
	if c.ValidateDamage("steam_test", "npc_3", -500) {
		t.Error("Expected negative damage to be blocked")
	}
	if drops != 2 {
		t.Errorf("Expected 2 drops, got %d", drops)
	}
}

func TestPalRulesValidation(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.PalDefenderRules.PalRules.DisallowedPassives = []string{"IllegalPassive_99"}

	r := palrules.NewPalRuleEngine(cfg)

	// 1. Valid Pal
	validPal := palrules.PalStats{
		CharacterID: "Anubis",
		Level:       50,
		Rank:        4,
		IVHp:        100,
		IVAttack:    95,
		IVDefense:   100,
		SoulHp:      20,
		SoulAttack:  20,
		SoulDefense: 20,
		SoulCraft:   20,
		Passives:    []string{"Legend", "EarthEmperor"},
	}
	if ok, reason := r.ValidatePal(validPal); !ok {
		t.Errorf("Expected valid pal to pass, failed: %s", reason)
	}

	// 2. Over-leveled Pal (Lv.85 > 80)
	invalidPal := validPal
	invalidPal.Level = 85
	if ok, _ := r.ValidatePal(invalidPal); ok {
		t.Error("Expected over-leveled pal to fail")
	}

	// 3. Over-ranked Pal (Rank 6 > 5)
	invalidRank := validPal
	invalidRank.Rank = 6
	if ok, _ := r.ValidatePal(invalidRank); ok {
		t.Error("Expected over-ranked pal to fail")
	}

	// 4. Over-IV Pal (IV 150 > 100)
	invalidIV := validPal
	invalidIV.IVHp = 150
	if ok, _ := r.ValidatePal(invalidIV); ok {
		t.Error("Expected over-IV pal to fail")
	}

	// 5. Disallowed Passive
	invalidPassive := validPal
	invalidPassive.Passives = []string{"IllegalPassive_99"}
	if ok, _ := r.ValidatePal(invalidPassive); ok {
		t.Error("Expected disallowed passive pal to fail")
	}
}

func TestContainerValidation(t *testing.T) {
	cfg := config.DefaultConfig()
	drops := 0

	c := NewContainerEngine(cfg, func(rule, player, details string) {
		drops++
	})

	// 1. Same guild, within 50m
	if !c.ValidateContainerAccess("steam_1", "Guild_A", "Guild_A", 1500) {
		t.Error("Expected same guild container access to pass")
	}

	// 2. Different guild (theft attempt)
	if c.ValidateContainerAccess("steam_1", "Guild_A", "Guild_B", 1500) {
		t.Error("Expected different guild container access to be blocked")
	}
	if drops != 1 {
		t.Errorf("Expected 1 drop, got %d", drops)
	}

	// 3. Distance > 50m (5000u)
	if c.ValidateContainerAccess("steam_1", "Guild_A", "Guild_A", 6500) {
		t.Error("Expected remote container access to be blocked")
	}
	if drops != 2 {
		t.Errorf("Expected 2 drops, got %d", drops)
	}
}

func TestBoothPriceValidation(t *testing.T) {
	cfg := config.DefaultConfig()
	b := NewBoothEngine(cfg)

	// 1. Normal high-tier Pal at fair price
	ok, minPrice, reason := b.ValidatePalListing("JetDragon", 50, 4, 200000)
	if !ok {
		t.Errorf("Expected normal Pal listing to pass, got rejected: %s", reason)
	}
	if minPrice < 50000 {
		t.Errorf("Expected minPrice for JetDragon Lv.50 to be > 50000, got %d", minPrice)
	}

	// 2. 1-Gold dumping / RMT transfer attempt on Pal
	ok, minPrice, reason = b.ValidatePalListing("JetDragon", 50, 4, 1)
	if ok {
		t.Errorf("Expected 1-Gold JetDragon listing to be rejected!")
	}
	if minPrice <= 1 {
		t.Errorf("Expected calculated minPrice, got %d", minPrice)
	}

	// 3. Absolute minimum price floor check (e.g. unlisted Pal Lamball Lv.1 listed for 10G < 1000G floor)
	ok, minPrice, _ = b.ValidatePalListing("Lamball", 1, 0, 10)
	if ok {
		t.Errorf("Expected underpriced Lamball listing to be rejected!")
	}
	if minPrice < 1000 {
		t.Errorf("Expected floor price >= 1000, got %d", minPrice)
	}

	// 3b. Lamball Lv.1 listed for fair 1,000G should PASS (solving false positives)
	ok, _, reason = b.ValidatePalListing("Lamball", 1, 0, 1000)
	if !ok {
		t.Errorf("Expected Lamball at 1000G to pass, got rejected: %s", reason)
	}

	// 3c. Wood 100 count listed for 100G (1G per unit) should PASS
	ok, _, reason = b.ValidateItemListing("Wood", 100, 100)
	if !ok {
		t.Errorf("Expected Wood x100 at 100G to pass, got rejected: %s", reason)
	}

	// 3d. Wood 100 count listed for 1G should be REJECTED
	ok, minWoodPrice, _ := b.ValidateItemListing("Wood", 100, 1)
	if ok {
		t.Errorf("Expected Wood x100 at 1G to be rejected!")
	}
	if minWoodPrice != 100 {
		t.Errorf("Expected minItemPrice=100 for 100 Wood, got %d", minWoodPrice)
	}

	// 4. Custom item minimum price (e.g. LaserRifle minimum 60,000G, attempted at 500G)
	ok, minItemPrice, _ := b.ValidateItemListing("LaserRifle", 1, 500)
	if ok {
		t.Errorf("Expected underpriced LaserRifle listing to be rejected!")
	}
	if minItemPrice != 60000 {
		t.Errorf("Expected minItemPrice=60000, got %d", minItemPrice)
	}

	// 5. Valid item price
	ok, _, _ = b.ValidateItemListing("LaserRifle", 1, 70000)
	if !ok {
		t.Errorf("Expected valid LaserRifle listing to pass!")
	}
}
