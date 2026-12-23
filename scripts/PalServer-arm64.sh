#!/bin/sh
UE_TRUE_SCRIPT_NAME=$(echo "$0" | xargs readlink -f)
UE_PROJECT_ROOT=$(dirname "$UE_TRUE_SCRIPT_NAME")
SOURCE="$UE_PROJECT_ROOT/linux64/steamclient.so"
DESTINATION="$UE_PROJECT_ROOT/Pal/Binaries/Linux/steamclient.so"
if [ ! -d "$(dirname "$DESTINATION")" ]; then
    echo "The destination directory does not exist: $(dirname "$DESTINATION")"
    exit 1
fi
if [ -f "$DESTINATION" ]; then
    echo "The file already exists: $DESTINATION"
else
    if cp "$SOURCE" "$DESTINATION"; then
        echo "The file has been successfully copied: $SOURCE -> $DESTINATION"
    else
        echo "Failed to copy the file: $SOURCE -> $DESTINATION"
        exit 1
    fi
fi

# Verified recall selects the configured active world and never replays recovery.
if [ -f "$UE_PROJECT_ROOT/security/palaegis-preboot.sh" ]; then
    sh "$UE_PROJECT_ROOT/security/palaegis-preboot.sh" "$UE_PROJECT_ROOT" || exit $?
fi

if [ -d "$UE_PROJECT_ROOT/Pal/Saved" ]; then
    # 3. Automated Quarantine Purge for detected illegal pals and items
    LEDGER_FILE="$UE_PROJECT_ROOT/Pal/Saved/quarantine_ledger.json"
    if [ -f "$LEDGER_FILE" ] && grep -q "pending_purge" "$LEDGER_FILE" 2>/dev/null; then
        echo "[PalAegis] 🚨 비인가 자산 몰수 대기열 감지! 부팅 전 세이브 일괄 몰수(Purge)를 실행합니다..."
        curl -s -X POST http://127.0.0.1:8080/api/palaegis/purge-quarantine
        echo "[PalAegis] 비인가 자산 몰수 처리 완료."
    fi

fi

PALSERVER="$UE_PROJECT_ROOT/Pal/Binaries/Linux/PalServer-Linux-Shipping"
EXPECTED_PALSERVER_SHA256="8d5c5cb6277a46713df2ad329d7b6887068b39fa98fcf84b8a5dfa3a00caa666"
case "${LD_PRELOAD:-} ${BOX64_LD_PRELOAD:-}" in
    *libpal_aegis_shim.so*)
        ACTUAL_PALSERVER_SHA256=$(sha256sum "$PALSERVER" | awk '{print $1}') || exit 1
        if [ "$ACTUAL_PALSERVER_SHA256" != "$EXPECTED_PALSERVER_SHA256" ]; then
            echo "[PalAegis] Refusing shim injection: unverified PalServer binary." >&2
            exit 1
        fi
        ;;
esac

chmod +x "$PALSERVER"
settings="$UE_PROJECT_ROOT/Pal/Saved/Config/LinuxServer/GameUserSettings.ini"
launch_world=$(awk -F= '$1 ~ /^[[:space:]]*DedicatedServerName[[:space:]]*$/ {gsub(/[[:space:]\r]/,"",$2); print $2}' "$settings" 2>/dev/null || true)
case "$launch_world" in *[!a-fA-F0-9]*|'') echo '[PalAegis] Invalid active world; server lifecycle lock unavailable.' >&2; exit 1;; esac
[ "${#launch_world}" -eq 32 ] || exit 1
save="$UE_PROJECT_ROOT/Pal/Saved/SaveGames/0/$launch_world/Level.sav"
lifecycle="$save.palaegis-lifecycle.lock"
exec 9>"$lifecycle" || exit 1
if ! flock -n 9; then
    echo "[PalAegis] Server launch refused: lifecycle lock is held: $lifecycle" >&2
    exit 1
fi
printf 'pid=%s\nmode=server\n' "$$" >&9
LD_LIBRARY_PATH=/home/steam/steamcmd/linux64:$LD_LIBRARY_PATH /usr/local/bin/box64 "$PALSERVER" Pal "$@" &
server_pid=$!
server_start=$(awk '{print $22}' "/proc/$server_pid/stat" 2>/dev/null || true)
launch_nonce=$(cat /proc/sys/kernel/random/uuid 2>/dev/null || printf '%s.%s' "$(date +%s)" "$$")
identity="$UE_PROJECT_ROOT/security/server-launch.identity"
identity_tmp="$identity.$$"
case "$server_pid:$server_start:$launch_nonce:$launch_world" in
    *[!a-zA-Z0-9:._-]*|:*|*:) ;;
    *)
        umask 077
        { printf 'version=1\nworld=%s\nserver_pid=%s\nserver_start=%s\nlaunch_nonce=%s\n' "$launch_world" "$server_pid" "$server_start" "$launch_nonce"; } > "$identity_tmp" && mv "$identity_tmp" "$identity"
        ;;
esac
trap 'kill -TERM "$server_pid" 2>/dev/null || true' TERM
trap 'kill -INT "$server_pid" 2>/dev/null || true' INT
while :; do
    wait "$server_pid"
    server_rc=$?
    kill -0 "$server_pid" 2>/dev/null || break
done
trap - TERM INT
pending="$UE_PROJECT_ROOT/security/recall.restart.pending"
ready="$UE_PROJECT_ROOT/security/recall.restart.ready"
if [ -f "$pending" ]; then
    pending_pid=$(awk -F= '$1 == "server_pid" {if (++n == 1) print $2} END {if (n != 1) exit 1}' "$pending" 2>/dev/null || true)
    pending_start=$(awk -F= '$1 == "server_start" {if (++n == 1) print $2} END {if (n != 1) exit 1}' "$pending" 2>/dev/null || true)
    pending_nonce=$(awk -F= '$1 == "launch_nonce" {if (++n == 1) print $2} END {if (n != 1) exit 1}' "$pending" 2>/dev/null || true)
    expires=$(awk -F= '$1 == "expires" {if (++n == 1) print $2} END {if (n != 1) exit 1}' "$pending" 2>/dev/null || true)
    now=$(date +%s)
    if [ "$server_rc" -eq 0 ] &&
       [ "$pending_pid" = "$server_pid" ] && [ "$pending_start" = "$server_start" ] && [ "$pending_nonce" = "$launch_nonce" ] &&
       case "$expires" in *[!0-9]*|'') false;; *) true;; esac &&
       [ "$now" -le "$expires" ]; then
        mv "$pending" "$ready"
    else
        rm -f "$pending"
    fi
fi
rm -f "$identity" "$identity_tmp"
flock -u 9
exec 9>&-
exit "$server_rc"
