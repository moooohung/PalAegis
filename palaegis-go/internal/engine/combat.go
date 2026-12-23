package engine

import (
	"fmt"
	"sync"
	"time"

	"palaegis/internal/config"
)

type AttackRecord struct {
	LastAttackTime time.Time
	Targets        map[string]time.Time
}

type CombatEngine struct {
	cfg       *config.Config
	mu        sync.Mutex
	attackers map[string]*AttackRecord
	onDrop    func(rule, player, details string)
	onBan     func(player, reason string)
}

func NewCombatEngine(cfg *config.Config, onDrop func(string, string, string), onBan func(string, string)) *CombatEngine {
	return &CombatEngine{
		cfg:       cfg,
		attackers: make(map[string]*AttackRecord),
		onDrop:    onDrop,
		onBan:     onBan,
	}
}

func (c *CombatEngine) ValidateDamage(sender, target string, damage int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()

	// 1. Extreme damage hack (PalDefender pveMaxToPalBanThreshold)
	if damage > c.cfg.PalDefenderRules.PveDamageBanThreshold {
		details := fmt.Sprintf("비인가 과도 데미지(%d > %d)", damage, c.cfg.PalDefenderRules.PveDamageBanThreshold)
		if c.onDrop != nil {
			c.onDrop("DAMAGE_HACK_DROP", sender, details)
		}
		if c.cfg.CombatDefense.InstantBanOnDamageHack && c.onBan != nil {
			c.onBan(sender, details)
		}
		return false
	}

	// 2. Negative damage check (Godmode/Heal exploit)
	if damage < 0 {
		details := fmt.Sprintf("음수 데미지 어택(%d)", damage)
		if c.onDrop != nil {
			c.onDrop("DAMAGE_NEGATIVE_DROP", sender, details)
		}
		return false
	}

	// 3. Attack Interval & Kill Aura tracker
	rec, exists := c.attackers[sender]
	if !exists {
		rec = &AttackRecord{
			LastAttackTime: now,
			Targets:        make(map[string]time.Time),
		}
		c.attackers[sender] = rec
	}

	// Rapid fire rate limit (min attack interval) - allow <= 5ms for shotgun/burst pellets
	dtMs := now.Sub(rec.LastAttackTime).Milliseconds()
	if dtMs > 5 && dtMs < int64(c.cfg.CombatDefense.MinAttackIntervalMs) {
		if c.onDrop != nil {
			c.onDrop("RAPID_ATTACK_DROP", sender, fmt.Sprintf("초고속 연타 어택 간격(%dms < %dms)", dtMs, c.cfg.CombatDefense.MinAttackIntervalMs))
		}
		return false
	}
	rec.LastAttackTime = now

	// Kill Aura (Targets per 100ms)
	if target != "" {
		// Clean targets older than 100ms
		windowCutoff := now.Add(-100 * time.Millisecond)
		for tID, tTime := range rec.Targets {
			if tTime.Before(windowCutoff) {
				delete(rec.Targets, tID)
			}
		}
		rec.Targets[target] = now

		if len(rec.Targets) > c.cfg.CombatDefense.KillAuraMaxTargetsPer100ms {
			details := fmt.Sprintf("100ms 내 다중 타겟 동시 타격(타겟 %d개 초과)", len(rec.Targets))
			if c.onDrop != nil {
				c.onDrop("KILL_AURA_DROP", sender, details)
			}
			return false
		}
	}

	return true
}

func (c *CombatEngine) ValidateInstantDeath(sender, target string) bool {
	// PalDefender ProcessDeath_ToServer_ToNPC malicious invocation
	details := fmt.Sprintf("비인가 ProcessDeath 강제 즉사 RPC 호출 (타겟: %s)", target)
	if c.onDrop != nil {
		c.onDrop("INSTANT_DEATH_DROP", sender, details)
	}
	if c.onBan != nil {
		c.onBan(sender, details)
	}
	return false
}
