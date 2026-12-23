package engine

import (
	"fmt"
	"math"
	"sync"
	"time"

	"palaegis/internal/config"
)

type ContainerEngine struct {
	cfg        *config.Config
	mu         sync.Mutex
	dismantles map[string][]time.Time
	onDrop     func(rule, player, details string)
}

func NewContainerEngine(cfg *config.Config, onDrop func(string, string, string)) *ContainerEngine {
	return &ContainerEngine{
		cfg:        cfg,
		dismantles: make(map[string][]time.Time),
		onDrop:     onDrop,
	}
}

func (c *ContainerEngine) ValidateContainerAccess(playerUID, playerGuild, containerGuild string, dist float64) bool {
	// 1. Guild Isolation (PalDefender CanInteractWithGroupID check)
	if c.cfg.BaseDefense.ProtectGuildChests && playerGuild != "" && containerGuild != "" && playerGuild != containerGuild {
		if c.onDrop != nil {
			c.onDrop("CHEST_THEFT_DROP", playerUID, fmt.Sprintf("타 길드 보관함 무단 열람 시도 (소속: %s != 대상: %s)", playerGuild, containerGuild))
		}
		return false
	}

	// 2. Distance check (PalDefender CanInteractWithContainer distance)
	maxDist := c.cfg.PalDefenderRules.InteractionDistanceMax
	if dist > maxDist {
		if c.onDrop != nil {
			c.onDrop("CHEST_REMOTE_DROP", playerUID, fmt.Sprintf("원거리 보관함 비인가 접근 (거리: %.1fm > %.1fm)", dist/100.0, maxDist/100.0))
		}
		return false
	}

	return true
}

func (c *ContainerEngine) ValidatePickupDistance(playerUID string, dist float64) bool {
	maxDist := c.cfg.PalDefenderRules.PickupDistanceMax
	if dist > maxDist {
		if c.onDrop != nil {
			c.onDrop("VACUUM_PICKUP_DROP", playerUID, fmt.Sprintf("진공 원거리 아이템 습득 시도 (거리: %.1fm > %.1fm)", dist/100.0, maxDist/100.0))
		}
		return false
	}
	return true
}

func (c *ContainerEngine) ValidateTreasureDistance(playerUID string, dist float64) bool {
	maxDist := c.cfg.PalDefenderRules.TreasureDistanceMax
	if dist > maxDist {
		if c.onDrop != nil {
			c.onDrop("TREASURE_REMOTE_DROP", playerUID, fmt.Sprintf("원거리 보물상자 개봉 시도 (거리: %.1fm > %.1fm)", dist/100.0, maxDist/100.0))
		}
		return false
	}
	return true
}

func (c *ContainerEngine) ValidateDismantle(playerUID string, isPalbox bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	// 1. PalBox Protection
	if isPalbox && c.cfg.BaseDefense.ProtectPalbox {
		if c.onDrop != nil {
			c.onDrop("PALBOX_GRIEF_DROP", playerUID, "거점 팰상자 비인가 파괴/철거 시도 차단")
		}
		return false
	}

	// 2. Dismantle Rate Limiter (Max per second)
	now := time.Now()
	cutoff := now.Add(-1 * time.Second)

	times := c.dismantles[playerUID]
	var recent []time.Time
	for _, t := range times {
		if t.After(cutoff) {
			recent = append(recent, t)
		}
	}
	recent = append(recent, now)
	c.dismantles[playerUID] = recent

	if len(recent) > c.cfg.GuildDefense.MaxDismantlePerSec {
		if c.onDrop != nil {
			c.onDrop("RAPID_DISMANTLE_DROP", playerUID, fmt.Sprintf("초당 철거 횟수 초과 (%d > %d/s)", len(recent), c.cfg.GuildDefense.MaxDismantlePerSec))
		}
		return false
	}

	return true
}

func CalcDistance(x1, y1, z1, x2, y2, z2 float64) float64 {
	dx := x1 - x2
	dy := y1 - y2
	dz := z1 - z2
	return math.Sqrt(dx*dx + dy*dy + dz*dz)
}
