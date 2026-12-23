package ipc

import "time"

// Inbound packet from C++ shim or PST
type InboundPacket struct {
	Event                     string `json:"event"`
	Action                    string `json:"action"`
	PID                       int    `json:"pid"`
	Version                   string `json:"version"`
	Arch                      string `json:"arch"`
	Time                      int64  `json:"time"`
	PERate                    int64  `json:"pe_rate"`
	PETotal                   int64  `json:"pe_total"`
	RPCDrops                  int64  `json:"rpc_drops"`
	DamageDrops               int64  `json:"damage_drops"`
	RapidDrops                int64  `json:"rapid_drops"`
	KillAuraDrops             int64  `json:"killaura_drops"`
	DismantleDrops            int64  `json:"dismantle_drops"`
	ChatDrops                 int64  `json:"chat_drops"`
	PalDropDrops              int64  `json:"pal_drop_drops"`
	BoothDrops                int64  `json:"booth_drops"`
	Hooked                    int    `json:"hooked"`
	PalDropHooked             int    `json:"pal_drop_hooked"`
	PalDropHookState          string `json:"pal_drop_hook_state"`
	SlotResync                int    `json:"slot_resync"`
	RaidEnhancementReady      int    `json:"raid_enhancement_ready"`
	RaidEnhancementActive     int    `json:"raid_enhancement_active"`
	RaidEnhancementReason     string `json:"raid_enhancement_reason"`
	RaidSnapshotAgeSec        int64  `json:"raid_snapshot_age_sec"`
	RaidTargetGUID            string `json:"raid_target_guid"`
	RaidTier                  int    `json:"raid_tier"`
	RaidEnhancementApplyCount int64  `json:"raid_enhancement_apply_count"`

	// Event specific fields
	Type      string `json:"type"`
	Sender    string `json:"sender"`
	Target    string `json:"target"`
	Damage    int64  `json:"damage"`
	Details   string `json:"details"`
	Message   string `json:"message"`
	Msg       string `json:"msg"`
	Category  int    `json:"category"`
	PlayerUID string `json:"player_uid"`
	Slot      int    `json:"slot"`
	ItemName  string `json:"item_name"`
	Name      string `json:"name"`
	Count     int    `json:"count"`
	Price     int64  `json:"price"`
	FairPrice int64  `json:"fair_price"`
	MinPrice  int64  `json:"min_price"`

	// Raid / Invader fields
	SquadName  string  `json:"squad,omitempty"`
	BaseName   string  `json:"base_name,omitempty"`
	LeaderPal  string  `json:"leader,omitempty"`
	EnemyLevel int     `json:"enemy_level,omitempty"`
	BaseX      float64 `json:"base_x,omitempty"`
	BaseY      float64 `json:"base_y,omitempty"`
	BaseZ      float64 `json:"base_z,omitempty"`
	CoordX     float64 `json:"coord_x,omitempty"`
	CoordY     float64 `json:"coord_y,omitempty"`
	CoordZ     float64 `json:"coord_z,omitempty"`
	BossA      string  `json:"boss_a,omitempty"`
	BossB      string  `json:"boss_b,omitempty"`
	RaidID     string  `json:"raid_id,omitempty"`
	BaseGUID   string  `json:"base_guid,omitempty"`
	PawnCount  int     `json:"pawn_count,omitempty"`
	Tier       int     `json:"tier,omitempty"`
	Direction  string  `json:"direction,omitempty"`
	Before     int64   `json:"before,omitempty"`
	After      int64   `json:"after,omitempty"`
}

type NightmareBaseItem struct {
	BaseGUID  string  `json:"base_guid"`
	GuildGUID string  `json:"guild_guid"`
	GuildName string  `json:"guild"`
	X         float64 `json:"x"`
	Y         float64 `json:"y"`
	Score     float64 `json:"score"`
	Lv80      int     `json:"lv80"`
	Tier      int     `json:"tier"`
}

type NightmareBaseSyncPacket struct {
	Event       string              `json:"event"`
	Mode        string              `json:"mode"`
	GeneratedAt int64               `json:"generated_at"`
	ExpiresAt   int64               `json:"expires_at"`
	Bases       []NightmareBaseItem `json:"bases"`
}

// ConfigSyncPacket sent to C++ Shim on SHIM_HELLO
type ConfigSyncPacket struct {
	Event                  string   `json:"event"`
	MaxDamage              int64    `json:"max_damage"`
	MinAttackIntervalMs    int      `json:"min_attack_interval_ms"`
	KillAuraMaxTargets     int      `json:"killaura_max_targets"`
	MaxDismantlePerSec     int      `json:"max_dismantle_per_sec"`
	MaxInteractionDistance float64  `json:"max_interaction_distance"`
	TreeLimiterIntervalMs  int      `json:"tree_limiter_interval_ms"`
	BlockPalDrop           int      `json:"block_pal_drop"`
	BoothDefenseActive     int      `json:"booth_defense_active"`
	PalAbsoluteMinPrice    int32    `json:"pal_abs_min_price"`
	PalMinPriceRate        float64  `json:"pal_min_price_rate"`
	ItemMinPriceRate       float64  `json:"item_min_price_rate"`
	ChatMaxLen             int      `json:"chat_max_len"`
	FoliageCooldownMs      int      `json:"foliage_cooldown_ms"`
	AdminPW                string   `json:"admin_pw,omitempty"`
	BannedChatWords        []string `json:"banned_chat_words"`
	BannedNames            []string `json:"banned_names"`
}

// SecurityEvent represents an anomaly or violation to be displayed on PST or sent to Discord
type SecurityEvent struct {
	Timestamp time.Time `json:"timestamp"`
	TimeStr   string    `json:"time_str"`
	EventType string    `json:"event_type"` // e.g. DAMAGE_HACK_DROP, SPEED_VIOLATION, CHEST_THEFT_DROP
	Severity  string    `json:"severity"`   // "info", "warning", "critical", "ban"
	Player    string    `json:"player"`
	Details   string    `json:"details"`
}

// ChatMessage represents a chat or system broadcast message
type ChatMessage struct {
	Timestamp    int64  `json:"timestamp"`
	TimeStr      string `json:"time_str"`
	Category     int    `json:"category"` // 0: 시스템/공지, 1: 전체, 4: 디스코드
	CategoryName string `json:"category_name"`
	Sender       string `json:"sender"`
	Message      string `json:"message"`
	PlayerUID    string `json:"player_uid"`
}
