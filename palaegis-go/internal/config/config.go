package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
)

type Config struct {
	RestAPI                  RestAPIConfig                  `json:"rest_api"`
	Detection                DetectionConfig                `json:"detection"`
	PalDefenderRules         PalDefenderConfig              `json:"paldefender_rules"`
	IPC                      IPCConfig                      `json:"ipc"`
	Discord                  DiscordConfig                  `json:"discord"`
	AdminWhitelist           []string                       `json:"admin_whitelist"`
	SaveAudit                SaveAuditConfig                `json:"save_audit"`
	Hibernation              HibernationConfig              `json:"hibernation"`
	ServerRebootAnnouncement RebootConfig                   `json:"server_reboot_announcement"`
	WelcomeAnnouncement      WelcomeConfig                  `json:"welcome_announcement"`
	CombatDefense            CombatDefenseConfig            `json:"combat_defense"`
	BaseDefense              BaseDefenseConfig              `json:"base_defense"`
	ChatDefense              ChatDefenseConfig              `json:"chat_defense"`
	GuildDefense             GuildDefenseConfig             `json:"guild_defense"`
	WorldDefense             WorldDefenseConfig             `json:"world_defense"`
	BoothDefense             BoothDefenseConfig             `json:"booth_defense"`
	LogFile                  string                         `json:"log_file"`

	// Derived fields
	SocketPerm os.FileMode `json:"-"`
	FilePath   string      `json:"-"`
}

type RestAPIConfig struct {
	Host               string  `json:"host"`
	Port               int     `json:"port"`
	User               string  `json:"user"`
	Password           string  `json:"password"`
	PollIntervalActive float64 `json:"poll_interval_active"`
	PollIntervalIdle   float64 `json:"poll_interval_idle"`
}

type DetectionConfig struct {
	SpeedThreshold           float64 `json:"speed_threshold"`
	ZAscentThreshold         float64 `json:"z_ascent_threshold"`
	ZUndermapThreshold       float64 `json:"z_undermap_threshold"`
	TeleportThreshold        float64 `json:"teleport_threshold"`
	TeleportGraceSeconds     float64 `json:"teleport_grace_seconds"`
	InitialLoginGraceSeconds float64 `json:"initial_login_grace_seconds"`
	StrikeDecaySeconds       float64 `json:"strike_decay_seconds"`
	StrikesRequired          int     `json:"strikes_required"`
	AutoBan                  bool    `json:"auto_ban"`
	BanReasonTemplate        string  `json:"ban_reason_template"`
}

type PalRulesConfig struct {
	MaxLevel           int      `json:"max_level"`
	MaxRank            int      `json:"max_rank"`
	MaxIV              int      `json:"max_iv"`
	MaxSoulUpgrade     int      `json:"max_soul_upgrade"`
	DisallowTowerBoss  bool     `json:"disallow_tower_boss"`
	DisallowedPassives []string `json:"disallowed_passives"`
}

type PalDefenderConfig struct {
	PickupDistanceMax           float64        `json:"pickup_distance_max"`
	TreasureDistanceMax         float64        `json:"treasure_distance_max"`
	InteractionDistanceMax      float64        `json:"interaction_distance_max"`
	PveDamageBanThreshold       int64          `json:"pve_damage_ban_threshold"`
	PvpPalDamageMax             int64          `json:"pvp_pal_damage_max"`
	PvpBuildingDamageMax        int64          `json:"pvp_building_damage_max"`
	FoliageDamageMinIntervalSec float64        `json:"foliage_damage_min_interval_sec"`
	OilrigBoxLocktimeSec        int            `json:"oilrig_box_locktime_sec"`
	PalRules                    PalRulesConfig `json:"pal_rules"`
}

type IPCConfig struct {
	UDSSocketPath     string `json:"uds_socket_path"`
	SocketPermissions string `json:"socket_permissions"`
}

type DiscordConfig struct {
	WebhookURL         string `json:"webhook_url"`
	NotifyOnWarning    bool   `json:"notify_on_warning"`
	NotifyOnBan        bool   `json:"notify_on_ban"`
	NotifyOnShimStatus bool   `json:"notify_on_shim_status"`
}

type SaveAuditConfig struct {
	Enabled                    bool     `json:"enabled"`
	PSTApiURL                  string   `json:"pst_api_url"`
	PollIntervalSeconds        float64  `json:"poll_interval_seconds"`
	MaxStackThreshold          int      `json:"max_stack_threshold"`
	RapidItemIncreaseThreshold int      `json:"rapid_item_increase_threshold"`
	MoneySurgeThreshold        int64    `json:"money_surge_threshold"`
	MoneyMaxCap                int64    `json:"money_max_cap"`
	DogcoinSurgeThreshold      int      `json:"dogcoin_surge_threshold"`
	CommonResourceExempt       []string `json:"common_resource_exempt"`
	MonitoredRareItems         []string `json:"monitored_rare_items"`
	Action                     string   `json:"action"`
	UseInotify                 bool     `json:"use_inotify"`
	SaveWatchDir               string   `json:"save_watch_dir"`
	DebounceSeconds            float64  `json:"debounce_seconds"`
}

type HibernationConfig struct {
	Enabled             bool    `json:"enabled"`
	IdleMetricsInterval float64 `json:"idle_metrics_interval"`
}

type RebootConfig struct {
	Enabled      bool    `json:"enabled"`
	DelaySeconds float64 `json:"delay_seconds"`
	Message      string  `json:"message"`
}

type WelcomeConfig struct {
	Enabled         bool     `json:"enabled"`
	DelaySeconds    float64  `json:"delay_seconds"`
	IntervalSeconds float64  `json:"interval_seconds"`
	Messages        []string `json:"messages"`
}

type CombatDefenseConfig struct {
	Enabled                    bool    `json:"enabled"`
	MaxDamageThreshold         int64   `json:"max_damage_threshold"`
	MinAttackIntervalMs        int     `json:"min_attack_interval_ms"`
	InstantBanOnDamageHack     bool    `json:"instant_ban_on_damage_hack"`
	KillAuraMaxTargetsPer100ms int     `json:"kill_aura_max_targets_per_100ms"`
	MaxInteractionDistance     float64 `json:"max_interaction_distance"`
}

type BaseDefenseConfig struct {
	Enabled            bool   `json:"enabled"`
	ProtectPalbox      bool   `json:"protect_palbox"`
	ProtectGuildChests bool   `json:"protect_guild_chests"`
	Action             string `json:"action"`
}

type ChatDefenseConfig struct {
	Enabled                    bool     `json:"enabled"`
	PreventAdminPasswordInChat bool     `json:"prevent_admin_password_in_chat"`
	MaxMessageLength           int      `json:"max_message_length"`
	BannedNames                []string `json:"banned_names"`
	BannedWords                []string `json:"banned_words"`
}

type GuildDefenseConfig struct {
	Enabled                      bool `json:"enabled"`
	PreventUnauthorizedGuildJoin bool `json:"prevent_unauthorized_guild_join"`
	ProtectLockedChests          bool `json:"protect_locked_chests"`
	MaxDismantlePerSec           int  `json:"max_dismantle_per_sec"`
}

type WorldDefenseConfig struct {
	Enabled                      bool `json:"enabled"`
	TreeDestructionMinIntervalMs int  `json:"tree_destruction_min_interval_ms"`
	MaxCapturePowerLevel         int  `json:"max_capture_power_level"`
}

type BoothDefenseConfig struct {
	Enabled             bool             `json:"enabled"`
	BlockPalDrop        bool             `json:"block_pal_drop"`
	PalMinPriceRate     float64          `json:"pal_min_price_rate"`
	PalAbsoluteMinPrice int32            `json:"pal_absolute_min_price"`
	ItemMinPriceRate    float64          `json:"item_min_price_rate"`
	CustomItemMinPrices map[string]int32 `json:"custom_item_min_prices"`
	ActionOnViolation     string           `json:"action_on_violation"`
	WarningMessage        string           `json:"warning_message"`
	PalDropWarningMessage string           `json:"pal_drop_warning_message"`
}

func DefaultConfig() *Config {
	return &Config{
		RestAPI: RestAPIConfig{
			Host:               "127.0.0.1",
			Port:               8212,
			User:               "admin",
			Password:           os.Getenv("PALAEGIS_REST_PASSWORD"),
			PollIntervalActive: 0.8,
			PollIntervalIdle:   2.0,
		},
		Detection: DetectionConfig{
			SpeedThreshold:           65000.0,
			ZAscentThreshold:         80000.0,
			ZUndermapThreshold:       -80000.0,
			TeleportThreshold:        15000.0,
			TeleportGraceSeconds:     5.0,
			InitialLoginGraceSeconds: 15.0,
			StrikeDecaySeconds:       60.0,
			StrikesRequired:          5,
			AutoBan:                  true,
			BanReasonTemplate:        "PalAegis Anti-Cheat: {reason}",
		},
		PalDefenderRules: PalDefenderConfig{
			PickupDistanceMax:           1500.0,
			TreasureDistanceMax:         1500.0,
			InteractionDistanceMax:      5000.0,
			PveDamageBanThreshold:       3000000,
			PvpPalDamageMax:             1000,
			PvpBuildingDamageMax:        100,
			FoliageDamageMinIntervalSec: 0.1,
			OilrigBoxLocktimeSec:        300,
			PalRules: PalRulesConfig{
				MaxLevel:          80,
				MaxRank:           5,
				MaxIV:             100,
				MaxSoulUpgrade:    20,
				DisallowTowerBoss: true,
			},
		},
		IPC: IPCConfig{
			UDSSocketPath:     "/palworld/security/pal_aegis.sock",
			SocketPermissions: "0666",
		},
		Discord: DiscordConfig{
			WebhookURL:         os.Getenv("PALAEGIS_DISCORD_WEBHOOK"),
			NotifyOnWarning:    true,
			NotifyOnBan:        true,
			NotifyOnShimStatus: true,
		},
		AdminWhitelist: []string{},
		SaveAudit: SaveAuditConfig{
			Enabled:                    true,
			PSTApiURL:                  "http://127.0.0.1:8080",
			PollIntervalSeconds:        60.0,
			MaxStackThreshold:          9999,
			RapidItemIncreaseThreshold: 5000,
			MoneySurgeThreshold:        10000000,
			MoneyMaxCap:                500000000,
			DogcoinSurgeThreshold:      5000,
			CommonResourceExempt: []string{
				"Wood", "Stone", "Fiber", "Ore", "Pal_crystal_s", "Arrow",
				"RoughBullet", "HandgunBullet", "RifleBullet", "ShotgunBullet",
				"MachingunBullet", "AssaultRifleBullet", "IronIngot", "StealIngot",
				"CopperIngot", "Cement", "Polymer", "Baked_Berry", "Charcoal",
				"Sulfur", "Coal", "CrudeOil", "Plasteel", "PalFluid", "Bone",
				"Leather", "Wool", "Horn", "ElectricOrgan", "FlameOrgan", "IceOrgan",
				"PalSphere", "PalSphere_Mega", "PalSphere_Giga", "PalSphere_Tera",
				"PalSphere_Master", "PalSphere_Legend", "PalSphere_Ultimate",
			},
			MonitoredRareItems: []string{
				"palsphere_legend", "palsphere_master", "dogcoin", "palupgradestone",
				"machineparts2", "blueprint_assaultrifle_5", "blueprint_rocketlauncher_5",
				"ancient_materials",
			},
			Action:          "log_and_notify",
			UseInotify:      true,
			SaveWatchDir:    "",
			DebounceSeconds: 2.0,
		},
		Hibernation: HibernationConfig{
			Enabled:             true,
			IdleMetricsInterval: 10.0,
		},
		ServerRebootAnnouncement: RebootConfig{
			Enabled:      false,
			DelaySeconds: 3.0,
			Message:      "",
		},
		WelcomeAnnouncement: WelcomeConfig{
			Enabled:         true,
			DelaySeconds:    3.0,
			IntervalSeconds: 1.0,
			Messages: []string{
				"{nickname}님, 서버에 접속하신 것을 환영합니다.",
				"서버 규칙을 준수해주세요.",
			},
		},
		CombatDefense: CombatDefenseConfig{
			Enabled:                    true,
			MaxDamageThreshold:         3000000,
			MinAttackIntervalMs:        20,
			InstantBanOnDamageHack:     true,
			KillAuraMaxTargetsPer100ms: 16,
			MaxInteractionDistance:     5000.0,
		},
		BaseDefense: BaseDefenseConfig{
			Enabled:            true,
			ProtectPalbox:      true,
			ProtectGuildChests: true,
			Action:             "drop_and_warn",
		},
		ChatDefense: ChatDefenseConfig{
			Enabled:                    true,
			PreventAdminPasswordInChat: true,
			MaxMessageLength:           256,
			BannedNames: []string{
				"Admin", "Administrator", "Server", "Pocketpair",
			},
		},
		GuildDefense: GuildDefenseConfig{
			Enabled:                      true,
			PreventUnauthorizedGuildJoin: true,
			ProtectLockedChests:          true,
			MaxDismantlePerSec:           8,
		},
		WorldDefense: WorldDefenseConfig{
			Enabled:                      true,
			TreeDestructionMinIntervalMs: 25,
			MaxCapturePowerLevel:         12,
		},
		BoothDefense: BoothDefenseConfig{
			Enabled:             true,
			BlockPalDrop:        true,
			PalMinPriceRate:     1.0,
			PalAbsoluteMinPrice: 1000,
			ItemMinPriceRate:    1.0,
			CustomItemMinPrices: map[string]int32{
				"RocketLauncher":      50000,
				"LaserRifle":          60000,
				"AssaultRifle":        25000,
				"SkillCard_HydroPump": 30000,
				"SkillCard_SolarBeam": 30000,
				"SkillCard_DarkLaser": 35000,
			},
			ActionOnViolation:     "reject_and_warn",
			WarningMessage:        "⚠️ 적정가 미만으로는 가판대에 등록할 수 없습니다.",
			PalDropWarningMessage: "⚠️ 팰을 바닥에 버릴 수 없습니다. 거래는 가판대를 이용해주세요.",
		},
		LogFile:    "security.log",
		SocketPerm: 0666,
	}
}

func LoadConfig(searchPaths ...string) (*Config, error) {
	cfg := DefaultConfig()

	var targetPath string
	for _, p := range searchPaths {
		if p != "" {
			if _, err := os.Stat(p); err == nil {
				targetPath = p
				break
			}
		}
	}

	if targetPath == "" {
		candidates := []string{
			"config.json",
			"/palworld/security/config.json",
			"/palworld/config.json",
		}
		for _, c := range candidates {
			if _, err := os.Stat(c); err == nil {
				targetPath = c
				break
			}
		}
	}

	if targetPath != "" {
		data, err := os.ReadFile(targetPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read config file %s: %w", targetPath, err)
		}
		if err := json.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("failed to unmarshal config json %s: %w", targetPath, err)
		}
		cfg.FilePath = targetPath
	}

	if cfg.RestAPI.Password == "" {
		if envPw := os.Getenv("PALAEGIS_REST_PASSWORD"); envPw != "" {
			cfg.RestAPI.Password = envPw
		} else if envPw := os.Getenv("ADMIN_PASSWORD"); envPw != "" {
			cfg.RestAPI.Password = envPw
		}
	}
	if cfg.Discord.WebhookURL == "" {
		if envWh := os.Getenv("PALAEGIS_DISCORD_WEBHOOK"); envWh != "" {
			cfg.Discord.WebhookURL = envWh
		} else if envWh := os.Getenv("DISCORD_WEBHOOK_URL"); envWh != "" {
			cfg.Discord.WebhookURL = envWh
		}
	}

	if cfg.IPC.SocketPermissions != "" {
		if val, err := strconv.ParseUint(cfg.IPC.SocketPermissions, 8, 32); err == nil {
			cfg.SocketPerm = os.FileMode(val)
		}
	}

	return cfg, nil
}
