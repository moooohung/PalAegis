package engine

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"palaegis/internal/config"
	"palaegis/internal/exporter"
	"palaegis/internal/ipc"
	"palaegis/internal/notifier"
	"palaegis/internal/restclient"
)

const (
	baseSnapshotMaxAge = 2 * time.Minute
	tier2Power         = 500.0
	tier3Power         = 1200.0
)

type BossPair struct {
	Theme, BossA, BossB, NameA, NameB string
}

var ElementalBossPairs = []BossPair{
	{Theme: "용/암흑 (Dragon/Dark)", BossA: "JetDragon", BossB: "NightLady", NameA: "제트래곤", NameB: "벨라루즈"},
	{Theme: "성/빙결 (Holy/Ice)", BossA: "Paladius", BossB: "WhiteAlienDragon", NameA: "팔라디우스", NameB: "베스티고"},
	{Theme: "화염/전기 (Fire/Electric)", BossA: "FireKirin", BossB: "ThunderDragonMan", NameA: "파이어키린", NameB: "전룡맨"},
}

type GuildBaseDefense struct {
	BaseGUID, GuildGUID, GuildName string
	CampLevel, WorkerCount         int
	GearScore                      float64
	Lv80Count, Rank5Count          int
	IsNightmare, Online, Eligible  bool
	Tier                           int
	DisabledWhy                    string
	SnapshotTime, LastRaidAt       time.Time
}

type RaidPhase string

const (
	RaidRequested      RaidPhase = "requested"
	RaidRegistered     RaidPhase = "registered"
	RaidSpawnConfirmed RaidPhase = "spawned"
	RaidFighting       RaidPhase = "fighting"
	RaidEnded          RaidPhase = "ended"
)

type RaidRuntime struct {
	RaidID, BaseGUID     string
	Phase                RaidPhase
	Tier                 int
	PawnCount            int
	Wave2Seen            bool
	Enhanced             bool
	StartedAt, UpdatedAt time.Time
}

type raidGuild struct {
	GUID          string `json:"id"`
	Name          string `json:"name"`
	BaseCampLevel int    `json:"base_camp_level"`
	BaseCamp      []struct {
		ID        string  `json:"id"`
		LocationX float64 `json:"location_x"`
		LocationY float64 `json:"location_y"`
	} `json:"base_camp"`
	Players []struct {
		PlayerUID string `json:"player_uid"`
		Nickname  string `json:"nickname"`
	} `json:"players"`
}

type RaidDirector struct {
	cfg        *config.Config
	restClient *restclient.Client
	discord    *notifier.DiscordNotifier
	httpClient *http.Client
	pstBaseURL string

	mu                     sync.RWMutex
	baseDefenses           map[string]*GuildBaseDefense
	nightmareBases         []ipc.NightmareBaseItem
	activeRaids            map[string]*RaidRuntime
	snapshotTime           time.Time
	snapshotFailure        string
	nativeEnhancementReady bool
	broadcastFn            func(string)
}

func NewRaidDirector(cfg *config.Config, rc *restclient.Client, d *notifier.DiscordNotifier, broadcast func(string)) *RaidDirector {
	pstBaseURL := strings.TrimRight(cfg.SaveAudit.PSTApiURL, "/")
	if pstBaseURL == "" {
		pstBaseURL = "http://127.0.0.1:8080"
	}
	ready := os.Getenv("PAL_AEGIS_NATIVE_ENHANCEMENT") == "1"
	return &RaidDirector{
		cfg: cfg, restClient: rc, discord: d, httpClient: &http.Client{Timeout: 5 * time.Second}, pstBaseURL: pstBaseURL,
		baseDefenses: make(map[string]*GuildBaseDefense), activeRaids: make(map[string]*RaidRuntime), broadcastFn: broadcast,
		nativeEnhancementReady: ready,
	}
}

func canonicalGUID(value string) (string, bool) {
	clean := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(value), "-", ""))
	if len(clean) != 32 {
		return "", false
	}
	if _, err := hex.DecodeString(clean); err != nil || clean == strings.Repeat("0", 32) {
		return "", false
	}
	return fmt.Sprintf("%s-%s-%s-%s-%s", clean[:8], clean[8:12], clean[12:16], clean[16:20], clean[20:]), true
}

func deployedPalPower(p exporter.WorkerPalDetail, policy config.PalRulesConfig) (float64, error) {
	if _, ok := canonicalGUID(p.InstanceID); !ok {
		return 0, fmt.Errorf("invalid pal guid")
	}
	if strings.TrimSpace(p.Species) == "" || p.Species == "Unknown" {
		return 0, fmt.Errorf("missing species")
	}
	if !p.RankObserved || !p.RankAttackObserved || !p.RankDefenceObserved || !p.RankHPObserved {
		return 0, fmt.Errorf("incomplete deployed pal stats")
	}
	if p.Level < 1 || (policy.MaxLevel > 0 && p.Level > policy.MaxLevel) || p.Rank < 0 ||
		(policy.MaxRank > 0 && p.Rank > policy.MaxRank) || p.RankAttack < 0 ||
		(policy.MaxSoulUpgrade > 0 && p.RankAttack > policy.MaxSoulUpgrade) || p.RankDefence < 0 ||
		(policy.MaxSoulUpgrade > 0 && p.RankDefence > policy.MaxSoulUpgrade) || p.RankHP < 0 ||
		(policy.MaxSoulUpgrade > 0 && p.RankHP > policy.MaxSoulUpgrade) {
		return 0, fmt.Errorf("invalid deployed pal stats")
	}
	souls := p.RankAttack + p.RankDefence + p.RankHP
	return float64(p.Level) + float64(p.Rank*20) + float64(souls)*2.5, nil
}

func (rd *RaidDirector) fetchGuilds() ([]raidGuild, error) {
	req, err := http.NewRequest(http.MethodGet, rd.pstBaseURL+"/api/guild", nil)
	if err != nil {
		return nil, err
	}
	resp, err := rd.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("guild snapshot returned status %d", resp.StatusCode)
	}
	var guilds []raidGuild
	if err := json.NewDecoder(resp.Body).Decode(&guilds); err != nil {
		return nil, err
	}
	return guilds, nil
}

// AuditBaseCampGearScores consumes only the exact deployed-worker snapshot.
// Failure expires prior authority instead of preserving a stale high-tier target.
func (rd *RaidDirector) AuditBaseCampGearScores(workers []exporter.BaseCampWorkerGroup, observedAt time.Time, valid bool) map[string]*GuildBaseDefense {
	if !valid || observedAt.IsZero() || time.Since(observedAt) > baseSnapshotMaxAge {
		rd.expireSnapshot("deployed-pal snapshot unavailable or stale")
		return rd.BaseDefenses()
	}
	guilds, err := rd.fetchGuilds()
	if err != nil {
		rd.expireSnapshot(err.Error())
		return rd.BaseDefenses()
	}
	online, err := rd.restClient.GetPlayers()
	if err != nil {
		rd.expireSnapshot("online player snapshot unavailable")
		return rd.BaseDefenses()
	}
	rd.applySnapshot(guilds, workers, online, observedAt)
	return rd.BaseDefenses()
}

func (rd *RaidDirector) expireSnapshot(reason string) {
	rd.mu.Lock()
	defer rd.mu.Unlock()
	rd.baseDefenses = make(map[string]*GuildBaseDefense)
	rd.nightmareBases = nil
	rd.snapshotTime = time.Time{}
	rd.snapshotFailure = reason
}

func resolveBaseAndGuildGUID(baseID string, guildGUID string, workers []exporter.BaseCampWorkerGroup) (resolvedBase string, resolvedGuild string, ok bool) {
	bGUID, bOK := canonicalGUID(baseID)
	gGUID, gOK := canonicalGUID(guildGUID)
	if bOK && gOK {
		return bGUID, gGUID, true
	}

	// PST format handling: baseID is uint32 decimal string (e.g. "1432778632")
	var prefixHex string
	if val, err := strconv.ParseUint(strings.TrimSpace(baseID), 10, 32); err == nil {
		u32 := uint32(val)
		prefixHex = fmt.Sprintf("%02x%02x%02x%02x", byte(u32), byte(u32>>8), byte(u32>>16), byte(u32>>24))
	}

	for _, w := range workers {
		wBaseClean := strings.ToLower(strings.ReplaceAll(w.BaseGUID, "-", ""))
		if len(wBaseClean) == 32 {
			if (bOK && strings.EqualFold(w.BaseGUID, bGUID)) || (prefixHex != "" && strings.HasPrefix(wBaseClean, prefixHex)) {
				resolvedBase, bOK = canonicalGUID(w.BaseGUID)
				if !gOK {
					resolvedGuild, gOK = canonicalGUID(w.GuildGUID)
				} else {
					resolvedGuild = gGUID
				}
				if bOK && gOK {
					return resolvedBase, resolvedGuild, true
				}
			}
		}
	}

	return "", "", false
}

func (rd *RaidDirector) applySnapshot(guilds []raidGuild, workers []exporter.BaseCampWorkerGroup, online []restclient.PlayerData, at time.Time) {
	onlineIDs := make(map[string]struct{}, len(online)*4)
	for _, p := range online {
		for _, id := range []string{p.UserID, p.PlayerID, p.Name} {
			if value := strings.ToLower(strings.TrimSpace(id)); value != "" {
				onlineIDs[value] = struct{}{}
			}
		}
		if len(p.PlayerID) >= 8 {
			if val, err := strconv.ParseUint(p.PlayerID[:8], 16, 32); err == nil {
				onlineIDs[strconv.FormatUint(val, 10)] = struct{}{}
			}
		}
	}

	type baseMeta struct {
		guildGUID, guildName string
		level                int
		online               bool
		x, y                 float64
	}
	bases := make(map[string]baseMeta)
	duplicateBases := make(map[string]struct{})
	for _, guild := range guilds {
		guildOnline := false
		for _, member := range guild.Players {
			uid := strings.ToLower(strings.TrimSpace(member.PlayerUID))
			nick := strings.ToLower(strings.TrimSpace(member.Nickname))
			if _, ok := onlineIDs[uid]; ok {
				guildOnline = true
				break
			}
			if nick != "" {
				if _, ok := onlineIDs[nick]; ok {
					guildOnline = true
					break
				}
			}
		}
		for _, base := range guild.BaseCamp {
			baseGUID, guildGUID, ok := resolveBaseAndGuildGUID(base.ID, guild.GUID, workers)
			if !ok {
				continue
			}
			if _, exists := bases[baseGUID]; exists {
				duplicateBases[baseGUID] = struct{}{}
				continue
			}
			bases[baseGUID] = baseMeta{guildGUID: guildGUID, guildName: guild.Name, level: guild.BaseCampLevel, online: guildOnline, x: base.LocationX, y: base.LocationY}
		}
	}

	newDefenses := make(map[string]*GuildBaseDefense, len(bases))
	for baseGUID, meta := range bases {
		newDefenses[baseGUID] = &GuildBaseDefense{BaseGUID: baseGUID, GuildGUID: meta.guildGUID, GuildName: meta.guildName,
			CampLevel: meta.level, Tier: 1, Online: meta.online, SnapshotTime: at, DisabledWhy: "missing deployed-pal snapshot"}
	}
	baseGroups := make(map[string][]exporter.BaseCampWorkerGroup)
	palBases := make(map[string]map[string]struct{})
	for _, group := range workers {
		baseGUID, ok := canonicalGUID(group.BaseGUID)
		if !ok {
			continue
		}
		baseGroups[baseGUID] = append(baseGroups[baseGUID], group)
		for _, worker := range group.Workers {
			palGUID, ok := canonicalGUID(worker.InstanceID)
			if !ok {
				continue
			}
			if palBases[palGUID] == nil {
				palBases[palGUID] = make(map[string]struct{})
			}
			palBases[palGUID][baseGUID] = struct{}{}
		}
	}

	enhanced := make([]ipc.NightmareBaseItem, 0)
	for baseGUID, def := range newDefenses {
		if _, duplicate := duplicateBases[baseGUID]; duplicate {
			def.DisabledWhy = "duplicate base guid metadata"
			continue
		}
		groups := baseGroups[baseGUID]
		if len(groups) != 1 {
			if len(groups) > 1 {
				def.DisabledWhy = "duplicate base guid snapshot"
			}
			continue
		}
		group := groups[0]
		groupGuild, ok := canonicalGUID(group.GuildGUID)
		if !ok || groupGuild != def.GuildGUID {
			def.DisabledWhy = "contradictory base ownership"
			continue
		}
		seen := make(map[string]struct{}, len(group.Workers))
		valid := true
		for _, worker := range group.Workers {
			palGUID, ok := canonicalGUID(worker.InstanceID)
			if !ok {
				def.DisabledWhy, valid = "invalid deployed pal guid", false
				break
			}
			if _, duplicate := seen[palGUID]; duplicate || len(palBases[palGUID]) != 1 {
				def.DisabledWhy, valid = "duplicate deployed pal guid", false
				break
			}
			seen[palGUID] = struct{}{}
			power, err := deployedPalPower(worker, rd.cfg.PalDefenderRules.PalRules)
			if err != nil {
				def.DisabledWhy, valid = err.Error(), false
				break
			}
			def.GearScore += power
			def.WorkerCount++
			if worker.Level == 80 {
				def.Lv80Count++
			}
			if worker.Rank >= 4 {
				def.Rank5Count++
			}
		}
		if !valid {
			def.GearScore, def.WorkerCount = 0, 0
			continue
		}
		def.DisabledWhy = ""
		def.Eligible = def.Online
		if !def.Online {
			def.DisabledWhy = "guild offline"
		}
		if def.GearScore >= tier3Power || def.Lv80Count >= 3 {
			def.Tier = 3
		} else if def.GearScore >= tier2Power {
			def.Tier = 2
		}
		def.IsNightmare = def.Tier == 3
		if def.Eligible && def.Tier >= 1 {
			meta := bases[baseGUID]
			enhanced = append(enhanced, ipc.NightmareBaseItem{BaseGUID: baseGUID, GuildGUID: def.GuildGUID, GuildName: def.GuildName,
				X: meta.x, Y: meta.y, Score: def.GearScore, Lv80: def.Lv80Count, Tier: def.Tier})
		}
	}

	rd.mu.Lock()
	rd.baseDefenses, rd.nightmareBases = newDefenses, enhanced
	rd.snapshotTime, rd.snapshotFailure = at, ""
	rd.mu.Unlock()
}

func (rd *RaidDirector) BaseDefenses() map[string]*GuildBaseDefense {
	rd.mu.RLock()
	defer rd.mu.RUnlock()
	result := make(map[string]*GuildBaseDefense, len(rd.baseDefenses))
	for id, def := range rd.baseDefenses {
		copyDef := *def
		result[id] = &copyDef
	}
	return result
}

// GetNightmareBasesSyncJSON always sends a complete snapshot. A fresh snapshot
// may be used for exact-identity observation without granting mutation rights.
func (rd *RaidDirector) GetNightmareBasesSyncJSON() []byte {
	rd.mu.RLock()
	defer rd.mu.RUnlock()
	mode := "observe_only"
	bases := make([]ipc.NightmareBaseItem, 0)
	var generatedAt int64
	var expiresAt int64
	if !rd.snapshotTime.IsZero() && time.Since(rd.snapshotTime) <= baseSnapshotMaxAge {
		mode = "observe_exact"
		bases = append(bases, rd.nightmareBases...)
		generatedAt = rd.snapshotTime.Unix()
		expiresAt = rd.snapshotTime.Add(baseSnapshotMaxAge).Unix()
		if rd.nativeEnhancementReady {
			mode = "verified"
		}
	}
	data, err := json.Marshal(ipc.NightmareBaseSyncPacket{Event: "NIGHTMARE_BASES_SYNC", Mode: mode, GeneratedAt: generatedAt, ExpiresAt: expiresAt, Bases: bases})
	if err != nil {
		return nil
	}
	return append(data, '\n')
}

func (rd *RaidDirector) defenceFor(baseGUID string) (*GuildBaseDefense, bool) {
	id, ok := canonicalGUID(baseGUID)
	if !ok {
		return nil, false
	}
	rd.mu.RLock()
	defer rd.mu.RUnlock()
	def, ok := rd.baseDefenses[id]
	if !ok || !def.Eligible || def.Tier < 2 || time.Since(def.SnapshotTime) > baseSnapshotMaxAge {
		return nil, false
	}
	copyDef := *def
	return &copyDef, true
}

func (rd *RaidDirector) OnRaidRequested(raidID, baseGUID string) bool {
	return rd.advanceRaid(raidID, baseGUID, "", RaidRequested, 0)
}

func (rd *RaidDirector) OnRaidRegistered(raidID, baseGUID string) bool {
	return rd.advanceRaid(raidID, baseGUID, RaidRequested, RaidRegistered, 0)
}

func (rd *RaidDirector) OnRaidSpawnConfirmed(raidID, baseGUID string, pawnCount int) bool {
	if pawnCount <= 0 {
		return false
	}
	rid, raidOK := canonicalGUID(raidID)
	bid, baseOK := canonicalGUID(baseGUID)
	if !raidOK || !baseOK {
		return false
	}
	rd.mu.Lock()
	defer rd.mu.Unlock()
	state := rd.activeRaids[rid]
	if state == nil || state.BaseGUID != bid {
		return false
	}
	if state.Phase == RaidRegistered {
		state.Phase = RaidSpawnConfirmed
	} else if state.Phase != RaidSpawnConfirmed && state.Phase != RaidFighting {
		return false
	}
	if pawnCount <= state.PawnCount {
		return false
	}
	state.PawnCount, state.UpdatedAt = pawnCount, time.Now()
	return true
}

func (rd *RaidDirector) OnRaidFighting(raidID, baseGUID string) bool {
	if !rd.advanceRaid(raidID, baseGUID, RaidSpawnConfirmed, RaidFighting, 0) {
		return false
	}
	rid, _ := canonicalGUID(raidID)
	rd.mu.RLock()
	state := rd.activeRaids[rid]
	enhanced := state != nil && state.Enhanced
	rd.mu.RUnlock()
	def, ok := rd.defenceFor(baseGUID)
	if !ok || !enhanced {
		log.Printf("[RaidDirector] observed vanilla fighting raid=%s base=%s pawns=%d", raidID, baseGUID, rd.activePawnCount(raidID))
		return true
	}
	if rd.broadcastFn != nil {
		rd.broadcastFn(fmt.Sprintf("⚔️ [강화 거점 습격] %s 거점에서 배치 팰 전력 %.0f점 기준 Tier %d 습격의 실제 교전이 확인되었습니다.", def.GuildName, def.GearScore, def.Tier))
	}
	log.Printf("[RaidDirector] fighting raid=%s base=%s pawns=%d tier=%d", raidID, baseGUID, rd.activePawnCount(raidID), def.Tier)
	return true
}

func (rd *RaidDirector) OnRaidEnhancementApplied(raidID, baseGUID string, tier int,
	direction string, before, after int64) bool {
	rid, raidOK := canonicalGUID(raidID)
	bid, baseOK := canonicalGUID(baseGUID)
	if !raidOK || !baseOK || tier < 2 || before <= 0 || after <= 0 ||
		(direction != "incoming" && direction != "outgoing") ||
		(direction == "incoming" && after >= before) ||
		(direction == "outgoing" && after <= before) {
		return false
	}
	rd.mu.Lock()
	state := rd.activeRaids[rid]
	if state == nil || state.BaseGUID != bid || state.Tier != tier ||
		(state.Phase != RaidSpawnConfirmed && state.Phase != RaidFighting) {
		rd.mu.Unlock()
		return false
	}
	first := !state.Enhanced
	state.Enhanced = true
	state.UpdatedAt = time.Now()
	rd.mu.Unlock()
	if first {
		if def, ok := rd.defenceFor(baseGUID); ok && rd.broadcastFn != nil {
			rd.broadcastFn(fmt.Sprintf("⚔️ [강화 거점 습격] %s 거점 Tier %d 피해 입력값 보정이 관측되었습니다. 실제 체력 변화는 별도 확인이 필요합니다.", def.GuildName, tier))
		}
		log.Printf("[RaidDirector] pre-call damage input adjusted raid=%s base=%s tier=%d direction=%s before=%d after=%d",
			raidID, baseGUID, tier, direction, before, after)
	}
	return true
}

func (rd *RaidDirector) activePawnCount(raidID string) int {
	rid, ok := canonicalGUID(raidID)
	if !ok {
		return 0
	}
	rd.mu.RLock()
	defer rd.mu.RUnlock()
	if state := rd.activeRaids[rid]; state != nil {
		return state.PawnCount
	}
	return 0
}

func (rd *RaidDirector) advanceRaid(raidID, baseGUID string, required, next RaidPhase, pawnCount int) bool {
	rid, raidOK := canonicalGUID(raidID)
	bid, baseOK := canonicalGUID(baseGUID)
	if !raidOK || !baseOK {
		return false
	}
	now := time.Now()
	rd.mu.Lock()
	defer rd.mu.Unlock()
	state := rd.activeRaids[rid]
	if required == "" {
		def := rd.baseDefenses[bid]
		if def == nil || !def.Eligible || def.Tier < 2 || now.Sub(def.SnapshotTime) > baseSnapshotMaxAge {
			return false
		}
		if state != nil {
			return false
		}
		state = &RaidRuntime{RaidID: rid, BaseGUID: bid, Tier: def.Tier, Enhanced: false, StartedAt: now}
		rd.activeRaids[rid] = state
	} else if state == nil || state.BaseGUID != bid || state.Phase != required {
		return false
	}
	state.Phase, state.UpdatedAt = next, now
	if pawnCount > 0 {
		state.PawnCount = pawnCount
	}
	return true
}

func (rd *RaidDirector) OnWave2(raidID, baseGUID, bossA, bossB string, pawnCount int) bool {
	// Hardcore enhancement preserves the vanilla raid roster and reward/loss
	// lifecycle. Custom boss or second-wave admission is deliberately disabled.
	return false
}

func (rd *RaidDirector) OnRaidEnd(raidID, baseGUID string) bool {
	rid, raidOK := canonicalGUID(raidID)
	bid, baseOK := canonicalGUID(baseGUID)
	if !raidOK || !baseOK {
		return false
	}
	rd.mu.Lock()
	defer rd.mu.Unlock()
	state := rd.activeRaids[rid]
	if state == nil || state.BaseGUID != bid || state.Phase == RaidEnded {
		return false
	}
	state.Phase, state.UpdatedAt = RaidEnded, time.Now()
	return true
}

func (rd *RaidDirector) OnRaidCleaned(raidID, baseGUID string) bool {
	rid, raidOK := canonicalGUID(raidID)
	bid, baseOK := canonicalGUID(baseGUID)
	if !raidOK || !baseOK {
		return false
	}
	rd.mu.Lock()
	defer rd.mu.Unlock()
	state := rd.activeRaids[rid]
	if state == nil || state.BaseGUID != bid || state.Phase != RaidEnded {
		return false
	}
	delete(rd.activeRaids, rid)
	return true
}

// OnRaidTrackingRetired drops only the exact native tracking identity. Map
// disappearance is not evidence that the vanilla raid ended or was cleaned.
func (rd *RaidDirector) OnRaidTrackingRetired(raidID, baseGUID string) bool {
	rid, raidOK := canonicalGUID(raidID)
	bid, baseOK := canonicalGUID(baseGUID)
	if !raidOK || !baseOK {
		return false
	}
	rd.mu.Lock()
	defer rd.mu.Unlock()
	state := rd.activeRaids[rid]
	if state == nil || state.BaseGUID != bid {
		return false
	}
	delete(rd.activeRaids, rid)
	return true
}
