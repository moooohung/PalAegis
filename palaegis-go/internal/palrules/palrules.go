package palrules

import (
	"fmt"
	"strings"

	"palaegis/internal/config"
)

type PalStats struct {
	CharacterID string   `json:"character_id"`
	Nickname    string   `json:"nickname"`
	Level       int      `json:"level"`
	Rank        int      `json:"rank"`
	IVHp        int      `json:"iv_hp"`
	IVAttack    int      `json:"iv_attack"`
	IVDefense   int      `json:"iv_defense"`
	SoulHp      int      `json:"soul_hp"`
	SoulAttack  int      `json:"soul_attack"`
	SoulDefense int      `json:"soul_defense"`
	SoulCraft   int      `json:"soul_craft"`
	Passives    []string `json:"passives"`
	IsTowerBoss bool     `json:"is_tower_boss"`
}

type PalRuleEngine struct {
	cfg *config.Config
}

func NewPalRuleEngine(cfg *config.Config) *PalRuleEngine {
	return &PalRuleEngine{cfg: cfg}
}

func (r *PalRuleEngine) ValidatePal(pal PalStats) (bool, string) {
	rules := r.cfg.PalDefenderRules.PalRules

	// 1. Max Level check (80)
	if pal.Level > rules.MaxLevel {
		return false, fmt.Sprintf("팰 비인가 초과 레벨: Lv.%d (최대: %d)", pal.Level, rules.MaxLevel)
	}

	// 2. Max Rank check (5)
	if pal.Rank > rules.MaxRank {
		return false, fmt.Sprintf("팰 비인가 초과 농축 랭크: %d성 (최대: %d)", pal.Rank, rules.MaxRank)
	}

	// 3. Max IV check (100)
	if pal.IVHp > rules.MaxIV || pal.IVAttack > rules.MaxIV || pal.IVDefense > rules.MaxIV {
		return false, fmt.Sprintf("팰 비인가 초과 개체값(IV): HP=%d ATK=%d DEF=%d (최대: %d)",
			pal.IVHp, pal.IVAttack, pal.IVDefense, rules.MaxIV)
	}

	// 4. Max Soul Upgrade check (20)
	if pal.SoulHp > rules.MaxSoulUpgrade || pal.SoulAttack > rules.MaxSoulUpgrade ||
		pal.SoulDefense > rules.MaxSoulUpgrade || pal.SoulCraft > rules.MaxSoulUpgrade {
		return false, fmt.Sprintf("팰 비인가 초과 영혼 강화: HP=%d ATK=%d DEF=%d CRAFT=%d (최대: %d)",
			pal.SoulHp, pal.SoulAttack, pal.SoulDefense, pal.SoulCraft, rules.MaxSoulUpgrade)
	}

	// 5. Tower Boss Pal check
	if rules.DisallowTowerBoss && (pal.IsTowerBoss || strings.Contains(strings.ToLower(pal.CharacterID), "towerboss")) {
		return false, fmt.Sprintf("비인가 타워 보스 포획 팰 감지: %s", pal.CharacterID)
	}

	// 6. Disallowed Passives check
	if len(rules.DisallowedPassives) > 0 {
		for _, p := range pal.Passives {
			for _, dis := range rules.DisallowedPassives {
				if strings.EqualFold(p, dis) {
					return false, fmt.Sprintf("비인가 금지 패시브 보유: %s", p)
				}
			}
		}
	}

	// 7. Passive count check (max 4)
	if len(pal.Passives) > 4 {
		return false, fmt.Sprintf("팰 비인가 초과 패시브: %d개 (최대: 4)", len(pal.Passives))
	}

	return true, ""
}

// IsExtremeViolation detects blatant, crash-inducing cheats that require immediate player kick to prevent pawn spawn crashes.
func (r *PalRuleEngine) IsExtremeViolation(pal PalStats) (bool, string) {
	// 1. Level > 80 (e.g. 255 causes nullptr dereference in DT_PalLevelData)
	if pal.Level > 80 {
		return true, fmt.Sprintf("초과 레벨: Lv.%d (최대 80)", pal.Level)
	}

	// 2. Rank > 5 (e.g. 10, 50, 60, 255 stars cause calculation overflow)
	if pal.Rank > 5 {
		return true, fmt.Sprintf("초과 농축 랭크: %d성 (최대 5성)", pal.Rank)
	}

	// 3. Passive count > 4
	if len(pal.Passives) > 4 {
		return true, fmt.Sprintf("초과 패시브 개수: %d개 (최대 4개)", len(pal.Passives))
	}

	// 4. Test dummy skills
	for _, p := range pal.Passives {
		if strings.HasPrefix(strings.ToLower(p), "test_") {
			return true, fmt.Sprintf("비인가 테스트 더미 패시브: %s", p)
		}
	}

	return false, ""
}
