package engine

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"palaegis/internal/config"
	"palaegis/internal/exporter"
	"palaegis/internal/ipc"
	"palaegis/internal/restclient"
)

const (
	testGuildGUID = "11111111-1111-1111-1111-111111111111"
	testBaseA     = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	testBaseB     = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	testRaid      = "cccccccc-cccc-cccc-cccc-cccccccccccc"
)

func raidTestDirector(broadcast func(string)) *RaidDirector {
	cfg := config.DefaultConfig()
	return NewRaidDirector(cfg, nil, nil, broadcast)
}

func raidGuilds(t *testing.T, body string) []raidGuild {
	t.Helper()
	var result []raidGuild
	if err := json.Unmarshal([]byte(body), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func testWorker(id string, level, rank int) exporter.WorkerPalDetail {
	return exporter.WorkerPalDetail{
		InstanceID: id, Species: "TestPal", Level: level, Rank: rank,
		RankAttack: 10, RankDefence: 10, RankHP: 10,
		RankObserved: true, RankAttackObserved: true, RankDefenceObserved: true, RankHPObserved: true,
	}
}

func strongWorkers(baseGUID string, count int) exporter.BaseCampWorkerGroup {
	group := exporter.BaseCampWorkerGroup{GuildGUID: testGuildGUID, GuildName: "renamable", BaseGUID: baseGUID}
	for i := 0; i < count; i++ {
		id := []byte(strings.Repeat("0", 32))
		id[31] = "123456789abcdef"[i%15]
		group.Workers = append(group.Workers, testWorker(string(id), 80, 5))
	}
	return group
}

func TestBaseScoresUseExactDeployedRosterAndBaseGUID(t *testing.T) {
	rd := raidTestDirector(nil)
	guilds := raidGuilds(t, `[{"id":"`+testGuildGUID+`","name":"before rename","base_camp_level":20,
		"base_camp":[{"id":"`+testBaseA+`","location_x":10,"location_y":20},{"id":"`+testBaseB+`","location_x":30,"location_y":40}],
		"players":[{"player_uid":"online-1"}]}]`)
	workers := []exporter.BaseCampWorkerGroup{
		strongWorkers(testBaseA, 5),
		{GuildGUID: testGuildGUID, BaseGUID: testBaseB, Workers: []exporter.WorkerPalDetail{testWorker("00000000-0000-0000-0000-00000000000f", 10, 0)}},
	}
	rd.applySnapshot(guilds, workers, []restclient.PlayerData{{UserID: "online-1"}}, time.Now())
	got := rd.BaseDefenses()
	if got[testBaseA].Tier != 3 || got[testBaseA].WorkerCount != 5 {
		t.Fatalf("base A did not use its deployed roster: %+v", got[testBaseA])
	}
	if got[testBaseB].Tier != 1 || got[testBaseB].WorkerCount != 1 {
		t.Fatalf("base B was contaminated by the other base: %+v", got[testBaseB])
	}

	guilds[0].Name = "after rename"
	rd.applySnapshot(guilds, workers, []restclient.PlayerData{{UserID: "online-1"}}, time.Now())
	if renamed := rd.BaseDefenses()[testBaseA]; renamed.GearScore != got[testBaseA].GearScore || renamed.GuildName != "after rename" {
		t.Fatalf("rename changed identity or score: %+v", renamed)
	}
}

func TestOnlinePlayerMatchingByNicknameAndHexConversion(t *testing.T) {
	rd := raidTestDirector(nil)
	// PST returns decimal player_uid "305419896" and nickname "TestPlayer"
	guilds := raidGuilds(t, `[{"id":"`+testGuildGUID+`","name":"TestGuild","base_camp_level":20,
		"base_camp":[{"id":"`+testBaseA+`","location_x":10,"location_y":20}],
		"players":[{"player_uid":"305419896","nickname":"TestPlayer"}]}]`)
	workers := []exporter.BaseCampWorkerGroup{strongWorkers(testBaseA, 3)}

	// Test 1: Match by REST Name "TestPlayer"
	rd.applySnapshot(guilds, workers, []restclient.PlayerData{{Name: "TestPlayer", PlayerID: "12345678000000000000000000000000"}}, time.Now())
	if def := rd.BaseDefenses()[testBaseA]; !def.Online || !def.Eligible {
		t.Fatalf("failed to match online player by Name/PlayerID hex: %+v", def)
	}

	// Test 2: Match by hex-to-dec conversion of PlayerID "12345678..." even if Name differs
	rd = raidTestDirector(nil)
	rd.applySnapshot(guilds, workers, []restclient.PlayerData{{Name: "DifferentName", PlayerID: "12345678000000000000000000000000"}}, time.Now())
	if def := rd.BaseDefenses()[testBaseA]; !def.Online || !def.Eligible {
		t.Fatalf("failed to match online player by hex-to-dec UID conversion: %+v", def)
	}
}

func TestPSTDecimalBaseIDResolution(t *testing.T) {
	rd := raidTestDirector(nil)
	// PST returns null/empty guild id and decimal base ID "1432778632" (0x55667788 -> 88 77 66 55)
	guilds := raidGuilds(t, `[{"name":"TestGuild","base_camp_level":20,
		"base_camp":[{"id":"1432778632","location_x":-10000.0,"location_y":20000.0}],
		"players":[{"player_uid":"305419896","nickname":"TestPlayer"}]}]`)

	targetBaseGUID := "88776655-4433-2211-8899-aabbccddeeff"
	targetGuildGUID := "11223344-5566-7788-99aa-bbccddeeff00"
	workerGroup := strongWorkers(targetBaseGUID, 3)
	workerGroup.GuildGUID = targetGuildGUID
	workerGroup.GuildName = "TestPlayer"
	workers := []exporter.BaseCampWorkerGroup{workerGroup}

	rd.applySnapshot(guilds, workers, []restclient.PlayerData{{Name: "TestPlayer", PlayerID: "12345678000000000000000000000000"}}, time.Now())

	def, exists := rd.BaseDefenses()[targetBaseGUID]
	if !exists {
		t.Fatalf("expected target base %s to be resolved from PST decimal ID, but not found", targetBaseGUID)
	}
	if !def.Online || !def.Eligible {
		t.Fatalf("expected resolved base to be online and eligible, got: %+v", def)
	}
	if def.GuildGUID != targetGuildGUID {
		t.Fatalf("expected resolved guild GUID %s, got: %s", targetGuildGUID, def.GuildGUID)
	}
}

func TestDeployedPowerIgnoresAcquisitionOrigin(t *testing.T) {
	policy := config.DefaultConfig().PalDefenderRules.PalRules
	local := testWorker("12121212-1212-1212-1212-121212121212", 80, 4)
	local.OwnerPlayerUID = "local-owner"
	imported := local
	imported.InstanceID = "34343434-3434-3434-3434-343434343434"
	imported.OwnerPlayerUID = "global-import-owner"
	a, errA := deployedPalPower(local, policy)
	b, errB := deployedPalPower(imported, policy)
	if errA != nil || errB != nil || a != b {
		t.Fatalf("origin changed deployed power: local=%v/%v imported=%v/%v", a, errA, b, errB)
	}
}

func TestBaseSnapshotFailsClosedOnDuplicateIncompleteOfflineAndEmpty(t *testing.T) {
	guilds := raidGuilds(t, `[{"id":"`+testGuildGUID+`","name":"guild","base_camp":[{"id":"`+testBaseA+`"},{"id":"`+testBaseB+`"}],"players":[{"player_uid":"online-1"}]}]`)

	t.Run("duplicate pal guid across bases", func(t *testing.T) {
		rd := raidTestDirector(nil)
		shared := testWorker("dddddddd-dddd-dddd-dddd-dddddddddddd", 80, 5)
		rd.applySnapshot(guilds, []exporter.BaseCampWorkerGroup{
			{GuildGUID: testGuildGUID, BaseGUID: testBaseA, Workers: []exporter.WorkerPalDetail{shared}},
			{GuildGUID: testGuildGUID, BaseGUID: testBaseB, Workers: []exporter.WorkerPalDetail{shared}},
		}, []restclient.PlayerData{{UserID: "online-1"}}, time.Now())
		for _, base := range []string{testBaseA, testBaseB} {
			if def := rd.BaseDefenses()[base]; def.Eligible || def.DisabledWhy != "duplicate deployed pal guid" {
				t.Fatalf("duplicate did not disable %s: %+v", base, def)
			}
		}
	})

	t.Run("missing stats", func(t *testing.T) {
		rd := raidTestDirector(nil)
		worker := testWorker("eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee", 80, 5)
		worker.RankHPObserved = false
		rd.applySnapshot(guilds, []exporter.BaseCampWorkerGroup{{GuildGUID: testGuildGUID, BaseGUID: testBaseA, Workers: []exporter.WorkerPalDetail{worker}}},
			[]restclient.PlayerData{{UserID: "online-1"}}, time.Now())
		if def := rd.BaseDefenses()[testBaseA]; def.Eligible || def.DisabledWhy != "incomplete deployed pal stats" {
			t.Fatalf("incomplete stats enabled enhancement: %+v", def)
		}
	})

	t.Run("offline", func(t *testing.T) {
		rd := raidTestDirector(nil)
		rd.applySnapshot(guilds, []exporter.BaseCampWorkerGroup{strongWorkers(testBaseA, 5)}, nil, time.Now())
		if def := rd.BaseDefenses()[testBaseA]; def.Eligible || def.DisabledWhy != "guild offline" {
			t.Fatalf("offline base enabled enhancement: %+v", def)
		}
	})

	t.Run("complete empty clears old roster", func(t *testing.T) {
		rd := raidTestDirector(nil)
		rd.applySnapshot(guilds, []exporter.BaseCampWorkerGroup{strongWorkers(testBaseA, 5)}, []restclient.PlayerData{{UserID: "online-1"}}, time.Now())
		rd.applySnapshot(guilds, []exporter.BaseCampWorkerGroup{{GuildGUID: testGuildGUID, BaseGUID: testBaseA}}, []restclient.PlayerData{{UserID: "online-1"}}, time.Now())
		if def := rd.BaseDefenses()[testBaseA]; !def.Eligible || def.GearScore != 0 || def.Tier != 1 || def.DisabledWhy != "" {
			t.Fatalf("empty snapshot retained old authority: %+v", def)
		}
	})

	t.Run("stale snapshot expires authority", func(t *testing.T) {
		rd := raidTestDirector(nil)
		rd.baseDefenses[testBaseA] = &GuildBaseDefense{BaseGUID: testBaseA, Eligible: true, Tier: 3}
		rd.AuditBaseCampGearScores(nil, time.Now().Add(-baseSnapshotMaxAge-time.Second), true)
		if len(rd.BaseDefenses()) != 0 {
			t.Fatal("stale source timestamp retained enhancement authority")
		}
	})
}

func TestExactObservationDoesNotGrantEnhancement(t *testing.T) {
	rd := raidTestDirector(nil)
	rd.nightmareBases = []ipc.NightmareBaseItem{{BaseGUID: testBaseA, Tier: 3}}
	rd.snapshotTime = time.Now()
	var packet ipc.NightmareBaseSyncPacket
	if err := json.Unmarshal(rd.GetNightmareBasesSyncJSON(), &packet); err != nil {
		t.Fatal(err)
	}
	if packet.Mode != "observe_exact" || len(packet.Bases) != 1 {
		t.Fatalf("fresh target was not available to the read-only observer: %+v", packet)
	}
	if packet.GeneratedAt == 0 || packet.ExpiresAt <= packet.GeneratedAt {
		t.Fatalf("fresh snapshot timestamps were not serialized: %+v", packet)
	}
}

func TestRaidLifecycleNeedsOrderedNativeEvidence(t *testing.T) {
	var messages []string
	rd := raidTestDirector(func(msg string) { messages = append(messages, msg) })
	guilds := raidGuilds(t, `[{"id":"`+testGuildGUID+`","name":"guild","base_camp":[{"id":"`+testBaseA+`"}],"players":[{"player_uid":"online-1"}]}]`)
	rd.applySnapshot(guilds, []exporter.BaseCampWorkerGroup{strongWorkers(testBaseA, 5)}, []restclient.PlayerData{{UserID: "online-1"}}, time.Now())

	if rd.OnRaidRegistered(testRaid, testBaseA) || rd.OnRaidSpawnConfirmed(testRaid, testBaseA, 15) {
		t.Fatal("registered/spawned state accepted without requested/registered evidence")
	}
	if !rd.OnRaidRequested(testRaid, testBaseA) || !rd.OnRaidRegistered(testRaid, testBaseA) {
		t.Fatal("ordered request/registration evidence rejected")
	}
	if rd.OnRaidSpawnConfirmed(testRaid, testBaseA, 0) || !rd.OnRaidSpawnConfirmed(testRaid, testBaseA, 4) {
		t.Fatal("pawn evidence gate failed")
	}
	if !rd.OnRaidSpawnConfirmed(testRaid, testBaseA, 5) || rd.OnRaidSpawnConfirmed(testRaid, testBaseA, 5) || rd.activePawnCount(testRaid) != 5 {
		t.Fatal("additional pawn count was not updated or duplicate count was accepted")
	}
	if !rd.OnRaidFighting(testRaid, testBaseA) || rd.OnRaidFighting(testRaid, testBaseA) || len(messages) != 0 {
		t.Fatalf("observation-only combat emitted an enhancement announcement: %v", messages)
	}
	if rd.OnRaidEnhancementApplied(testRaid, testBaseA, 2, "incoming", 100, 67) {
		t.Fatal("mismatched tier enhancement evidence was accepted")
	}
	if !rd.OnRaidEnhancementApplied(testRaid, testBaseA, 3, "incoming", 100, 50) || len(messages) != 1 {
		t.Fatalf("actual damage application evidence was not accepted: %v", messages)
	}
	if !rd.OnRaidEnhancementApplied(testRaid, testBaseA, 3, "outgoing", 100, 135) || len(messages) != 1 {
		t.Fatalf("valid repeated enhancement evidence was not deduplicated: %v", messages)
	}
	if rd.OnWave2(testRaid, testBaseA, "JetDragon", "NightLady", 2) {
		t.Fatal("custom wave/species admission must remain disabled")
	}
	if len(messages) != 1 {
		t.Fatalf("disabled custom wave emitted an announcement: %v", messages)
	}
	rd.expireSnapshot("test expiry")
	if !rd.OnRaidEnd(testRaid, testBaseA) || !rd.OnRaidCleaned(testRaid, testBaseA) {
		t.Fatal("snapshot expiry prevented observed incident cleanup")
	}
}

func TestRaidTrackingRetiredRequiresExactIdentityAndAllowsNextRaid(t *testing.T) {
	rd := raidTestDirector(nil)
	guilds := raidGuilds(t, `[{"id":"`+testGuildGUID+`","name":"guild","base_camp":[{"id":"`+testBaseA+`"}],"players":[{"player_uid":"online-1"}]}]`)
	rd.applySnapshot(guilds, []exporter.BaseCampWorkerGroup{strongWorkers(testBaseA, 5)}, []restclient.PlayerData{{UserID: "online-1"}}, time.Now())
	if !rd.OnRaidRequested(testRaid, testBaseA) {
		t.Fatal("first raid was not admitted")
	}
	if rd.OnRaidTrackingRetired(testRaid, testGuildGUID) || rd.OnRaidTrackingRetired(testBaseA, testBaseA) {
		t.Fatal("mismatched tracking identity retired the raid")
	}
	if rd.OnRaidRequested(testRaid, testBaseA) {
		t.Fatal("duplicate raid was admitted before retirement")
	}
	if !rd.OnRaidTrackingRetired(testRaid, testBaseA) || rd.OnRaidTrackingRetired(testRaid, testBaseA) {
		t.Fatal("exact tracking retirement did not occur once")
	}
	if !rd.OnRaidRequested(testRaid, testBaseA) {
		t.Fatal("next raid was blocked after exact tracking retirement")
	}
}
