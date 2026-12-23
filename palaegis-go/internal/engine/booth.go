package engine

import (
	"fmt"
	"math"
	"strings"

	"palaegis/internal/config"
)

// BoothEngine handles fair-price calculation and underpriced listing detection for PalBooth and ItemBooth.
type BoothEngine struct {
	cfg            *config.Config
	palBasePrices  map[string]int32
	itemBasePrices map[string]int32
}

func NewBoothEngine(cfg *config.Config) *BoothEngine {
	engine := &BoothEngine{
		cfg:            cfg,
		palBasePrices:  make(map[string]int32),
		itemBasePrices: make(map[string]int32),
	}
	engine.initPriceTables()
	return engine
}

func (b *BoothEngine) initPriceTables() {
	// Base values for prominent Pals (Unreal Engine internal CharacterID)
	b.palBasePrices["JetDragon"] = 25000
	b.palBasePrices["FrostDragon"] = 22000
	b.palBasePrices["SaintCentaur"] = 22000
	b.palBasePrices["BlackCentaur"] = 22000
	b.palBasePrices["ThunderDragonMan"] = 18000
	b.palBasePrices["BlackMetalDragon"] = 20000
	b.palBasePrices["VolcanicMonster"] = 15000
	b.palBasePrices["IceHorse"] = 22000
	b.palBasePrices["IceHorse_Dark"] = 24000
	b.palBasePrices["Anubis"] = 16000
	b.palBasePrices["Horus"] = 14000
	b.palBasePrices["Fengyunrunner"] = 10000
	b.palBasePrices["CatMage"] = 8000
	b.palBasePrices["Bastet"] = 5000
	b.palBasePrices["SheepBall"] = 1000
	b.palBasePrices["Lamball"] = 1000
	b.palBasePrices["ChickenPal"] = 1000
	b.palBasePrices["Chikipi"] = 1000
	b.palBasePrices["PinkCat"] = 1000
	b.palBasePrices["Cattiva"] = 1000

	// Raw common materials (1G ~ 5G)
	b.itemBasePrices["Wood"] = 1
	b.itemBasePrices["Stone"] = 1
	b.itemBasePrices["Fiber"] = 1
	b.itemBasePrices["Berry"] = 2
	b.itemBasePrices["Baked_Berry"] = 2
	b.itemBasePrices["Pal_crystal_s"] = 5
	b.itemBasePrices["Charcoal"] = 3
	b.itemBasePrices["Arrow"] = 2
	b.itemBasePrices["Bone"] = 3
	b.itemBasePrices["Horn"] = 5
	b.itemBasePrices["Leather"] = 5
	b.itemBasePrices["Wool"] = 3

	// Intermediate materials (10G ~ 50G)
	b.itemBasePrices["Ore"] = 10
	b.itemBasePrices["IronIngot"] = 20
	b.itemBasePrices["CopperIngot"] = 20
	b.itemBasePrices["StealIngot"] = 40
	b.itemBasePrices["Cement"] = 15
	b.itemBasePrices["Gunpowder"] = 20
	b.itemBasePrices["Nail"] = 20
	b.itemBasePrices["Sulfur"] = 15
	b.itemBasePrices["Coal"] = 15

	// Advanced materials (80G ~ 500G)
	b.itemBasePrices["Polymer"] = 80
	b.itemBasePrices["PalMetalIngot"] = 200
	b.itemBasePrices["CarbonFiber"] = 100
	b.itemBasePrices["CircuitBoard"] = 150
	b.itemBasePrices["Ancient_Materials"] = 300
	b.itemBasePrices["MachineParts2"] = 500

	// Default base prices for items (Gold per unit)
	b.itemBasePrices["RocketLauncher"] = 50000
	b.itemBasePrices["LaserRifle"] = 60000
	b.itemBasePrices["AssaultRifle"] = 25000
	b.itemBasePrices["Shotgun_Pump"] = 15000
	b.itemBasePrices["Shotgun"] = 15000
	b.itemBasePrices["Handgun"] = 5000
	b.itemBasePrices["PalSphere_Ultimate"] = 20000
	b.itemBasePrices["PalSphere_Master"] = 5000
	b.itemBasePrices["PalSphere_Ultra"] = 5000
	b.itemBasePrices["PalSphere_Legend"] = 10000
	b.itemBasePrices["PalSphere_Tera"] = 1500
	b.itemBasePrices["PalSphere_Giga"] = 800
	b.itemBasePrices["PalSphere_Mega"] = 400
	b.itemBasePrices["PalSphere"] = 100
	b.itemBasePrices["SkillCard_HydroPump"] = 30000
	b.itemBasePrices["SkillCard_SolarBeam"] = 30000
	b.itemBasePrices["SkillCard_DarkLaser"] = 35000
	b.itemBasePrices["SkillCard_ThunderBolt"] = 30000
	b.itemBasePrices["ExplosiveBullet"] = 500
	b.itemBasePrices["RoughBullet"] = 10
	b.itemBasePrices["HandgunBullet"] = 20
	b.itemBasePrices["RifleBullet"] = 50
	b.itemBasePrices["ShotgunBullet"] = 40
	b.itemBasePrices["AssaultRifleBullet"] = 70
	b.itemBasePrices["Money"] = 1
	b.itemBasePrices["DogCoin"] = 1000
	b.itemBasePrices["Ruby"] = 2500
	b.itemBasePrices["Sapphire"] = 3500
	b.itemBasePrices["Diamond"] = 6000
}

// CalcPalMinPrice calculates the minimum fair price for a Pal based on ID, level, and condensation rank.
func (b *BoothEngine) CalcPalMinPrice(characterID string, level int, rank int) int32 {
	base, exists := b.palBasePrices[characterID]
	if !exists {
		// Clean ID prefix if any (e.g. "Pal_Boss_JetDragon" -> "JetDragon")
		for k, v := range b.palBasePrices {
			if strings.Contains(strings.ToLower(characterID), strings.ToLower(k)) {
				base = v
				exists = true
				break
			}
		}
	}
	if !exists {
		// Default base price for unlisted Pals
		base = b.cfg.BoothDefense.PalAbsoluteMinPrice
		if base <= 0 {
			base = 1000
		}
	}

	if level <= 0 {
		level = 1
	}
	if rank < 0 {
		rank = 0
	}

	// Formula: Base * (1 + 0.05 * (level - 1)) * (1 + 0.25 * rank) * PalMinPriceRate
	levelMultiplier := 1.0 + float64(level-1)*0.05
	rankMultiplier := 1.0 + float64(rank)*0.25
	rate := b.cfg.BoothDefense.PalMinPriceRate
	if rate <= 0 {
		rate = 1.0
	}

	calculated := float64(base) * levelMultiplier * rankMultiplier * rate
	minFloor := float64(b.cfg.BoothDefense.PalAbsoluteMinPrice)
	if minFloor <= 0 {
		minFloor = 1000
	}

	if calculated < minFloor {
		calculated = minFloor
	}

	return int32(calculated)
}

// CalcItemMinPrice calculates the minimum fair price for an item stack.
func (b *BoothEngine) CalcItemMinPrice(itemID string, count int) int32 {
	if count <= 0 {
		count = 1
	}

	// Check custom prices first
	if b.cfg.BoothDefense.CustomItemMinPrices != nil {
		if custom, ok := b.cfg.BoothDefense.CustomItemMinPrices[itemID]; ok && custom > 0 {
			total := float64(custom) * float64(count)
			if total > float64(math.MaxInt32-1) {
				return math.MaxInt32 - 1
			}
			return int32(total)
		}
	}

	base, ok := b.itemBasePrices[itemID]
	if !ok {
		// Look for fuzzy match
		for k, v := range b.itemBasePrices {
			if strings.Contains(strings.ToLower(itemID), strings.ToLower(k)) {
				base = v
				ok = true
				break
			}
		}
	}

	if !ok {
		// Default minimum for any non-trivial item (e.g. 10 gold per unit)
		base = 10
	}

	rate := b.cfg.BoothDefense.ItemMinPriceRate
	if rate <= 0 {
		rate = 1.0
	}

	calc := float64(base) * float64(count) * rate
	if calc > float64(math.MaxInt32-1) {
		return math.MaxInt32 - 1
	}
	if calc < 1.0 {
		return 1
	}

	return int32(calc)
}

// ValidatePalListing checks if the Pal price satisfies the floor price policy.
func (b *BoothEngine) ValidatePalListing(characterID string, level int, rank int, price int32) (bool, int32, string) {
	if !b.cfg.BoothDefense.Enabled {
		return true, price, ""
	}

	minPrice := b.CalcPalMinPrice(characterID, level, rank)
	if price < minPrice {
		reason := fmt.Sprintf("팰(%s Lv.%d 랭크%d) 등록가 %d G는 최저 적정가 %d G 미만입니다.",
			characterID, level, rank, price, minPrice)
		return false, minPrice, reason
	}

	return true, minPrice, ""
}

// ValidateItemListing checks if the Item price satisfies the floor price policy.
func (b *BoothEngine) ValidateItemListing(itemID string, count int, price int32) (bool, int32, string) {
	if !b.cfg.BoothDefense.Enabled {
		return true, price, ""
	}

	minPrice := b.CalcItemMinPrice(itemID, count)
	if price < minPrice {
		reason := fmt.Sprintf("아이템(%s x%d) 등록가 %d G는 최저 적정가 %d G 미만입니다.",
			itemID, count, price, minPrice)
		return false, minPrice, reason
	}

	return true, minPrice, ""
}
