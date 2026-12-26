package drivers

import (
	"fmt"
	"strings"

	"github.com/disfelz/unblock/internal/transport"
)

// DomainUpdateScript applies previously staged files. Only fixed file names are used
// in the transaction; domain text and proxy settings are never shell arguments.
func DomainUpdateScript(base, stage, runBin, dnsDir string, totalRAM int) string {
	names := "domains.txt permanent.json config.json"
	body := classicDomainUpdate
	if dnsDir != "" {
		names = "domains.txt permanent.json dnsmasq-unblock.conf ipset-static.restore"
		body = ipsetDNSPaths(dnsDir) + hotDomainUpdate
	}
	return "#!/bin/sh\nset -eu\numask 077\nPATH=/usr/sbin:/sbin:/usr/bin:/bin\nexport PATH\n" +
		"BASE=" + transport.ShellQuote(base) + "\nSTAGE=" + transport.ShellQuote(stage) + "\nRUN_BIN=" + transport.ShellQuote(runBin) +
		"\nFILES=" + transport.ShellQuote(names) + "\nstrict_checks=0\n" + domainTransaction + domainMemoryEnv(totalRAM) + body
}

func domainMemoryEnv(ram int) string {
	limit, gc := permanentMemorySettings(ram)
	return fmt.Sprintf("export GOMEMLIMIT=%s GOGC=%d\n", limit, gc)
}

const domainTransaction = `
changed=0
committed=0
timer=
arm_timeout() {
    (
        sleep 90
        [ -d "$STAGE" ] && kill -TERM "$$"
    ) </dev/null >/dev/null 2>&1 8>&- 9>&- &
    timer=$!
}
cleanup_upload() {
    for name in $FILES dnsmasq-live ipset-owned dnsmasq-owned permanent.json.expected config.json.expected rules-up.sh.expected domain-source.name domain-source.expected; do
        rm -f "$STAGE/$name.new" "$STAGE/$name.prev" "$STAGE/$name"
    done
    rmdir "$STAGE" 2>/dev/null || :
}
finish() {
    rc=$?
    trap - EXIT
    trap '' TERM INT HUP
    if [ -n "$timer" ]; then kill "$timer" 2>/dev/null || :; fi
    if [ "$committed" = 0 ] && [ "$changed" = 1 ]; then
        rollback || rc=86
    fi
    if [ "$rc" -ne 86 ]; then cleanup_upload || :; fi
    exit "$rc"
}
trap '' HUP
trap 'exit 85' TERM INT
trap finish EXIT
[ -f "$BASE/permanent.json" ] || exit 81
[ ! -L "$BASE/.domains-update.lock" ] && [ ! -L /tmp/unblock-start.lock ] || exit 81
exec 8>>"$BASE/.domains-update.lock"
flock -n -x 8 || exit 81
exec 9>>/tmp/unblock-start.lock
lock_start() {
    attempt=0
    until flock -n -x 9; do
        [ "$attempt" -lt 12 ] || return 1
        attempt=$((attempt+1))
        sleep 1
    done
}
lock_start || exit 81
cmp -s "$BASE/permanent.json" "$STAGE/permanent.json.expected" || exit 81
# Guard the authoritative domain source, including fallback priority, under the same lock.
if [ -e "$STAGE/domain-source.name" ]; then
    source=$(cat "$STAGE/domain-source.name") || exit 81
    case "$source" in
        domains.txt) ;;
        dnsmasq-unblock.conf) [ ! -e "$BASE/domains.txt" ] && [ ! -L "$BASE/domains.txt" ] || exit 81 ;;
        config.json)
            [ ! -e "$BASE/domains.txt" ] && [ ! -L "$BASE/domains.txt" ] || exit 81
            [ ! -e "$BASE/dnsmasq-unblock.conf" ] && [ ! -L "$BASE/dnsmasq-unblock.conf" ] || exit 81 ;;
        *) exit 81 ;;
    esac
    [ -f "$BASE/$source" ] && [ ! -L "$BASE/$source" ] || exit 81
    cmp -s "$BASE/$source" "$STAGE/domain-source.expected" || exit 81
fi
for name in $FILES; do
    [ -s "$STAGE/$name.new" ] && [ ! -L "$STAGE/$name.new" ] || exit 81
    [ ! -L "$BASE/$name" ] || exit 81
    if [ -e "$BASE/$name" ]; then
        [ -f "$BASE/$name" ] || exit 81
        cp "$BASE/$name" "$STAGE/$name.prev" || exit 81
    fi
done
restore_file() {
    if [ -f "$STAGE/$1.prev" ]; then
        mv -f "$STAGE/$1.prev" "$BASE/$1"
    else
        rm -f "$BASE/$1"
    fi
}
replace_files() {
    for name in $FILES; do
        mv -f "$STAGE/$name.new" "$BASE/$name" || return 1
    done
}
verify_service() {
    verification=$("$BASE/verify.sh" 8>&- 9>&-) || return 1
    printf '%s\n' "$verification" | grep -Fxq 'service_running=1' || return 1
    if [ "$strict_checks" = 1 ]; then
        for key in direct_https_ok tunnel_https_ok dns_ok; do
            printf '%s\n' "$verification" | grep -Fxq "$key=1" || return 1
        done
    fi
    if printf '%s\n' "$verification" | grep -Eq '^(direct|tunnel)_https_ok=0$'; then return 1; fi
}
`

const classicDomainUpdate = `
cmp -s "$BASE/config.json" "$STAGE/config.json.expected" || exit 81
if [ ! -x "$RUN_BIN" ]; then "$BASE/check.sh" 8>&- 9>&- || exit 82; fi
"$RUN_BIN" check -c "$STAGE/config.json.new" 8>&- 9>&- >/dev/null 2>&1 || exit 82
restart_service() {
    # Older start.sh and stop.sh acquire the same lock themselves.
    flock -u 9 || return 1
    result=0
    "$BASE/stop.sh" 8>&- 9>&- && "$BASE/start.sh" 8>&- 9>&- || result=$?
    lock_start || return 1
    return "$result"
}
rollback() {
    lock_start || return 1
    for name in $FILES; do restore_file "$name" || return 1; done
    restart_service && verify_service
}
arm_timeout
changed=1
replace_files || exit 83
restart_service || exit 84
verify_service || exit 84
committed=1
printf '%s\n' "$verification"
`

var hotDomainUpdate = strings.NewReplacer("@CREATE_NEW@", strings.Replace(ipsetCreate, "create unblock ", "create unblock_new ", 1),
	"@CREATE_MAIN@", ipsetCreate).Replace(`
owned_set=0
swapped=0
created_main=0
dns_changed=0
boot_id=$(cat /proc/sys/kernel/random/boot_id) || exit 81
[ -n "$boot_id" ] && [ -d "$DNSMASQ_CONF_DIR" ] && [ -x /etc/init.d/dnsmasq ] || exit 81
dnsmasq --test -C "$STAGE/dnsmasq-unblock.conf.new" 8>&- 9>&- >/dev/null 2>&1 || exit 82
if [ -e "$DNS_FILE" ] || [ -L "$DNS_FILE" ]; then
    [ ! -L "$DNS_FILE" ] && [ -f "$BASE/dnsmasq-owned" ] && cmp -s "$DNS_SOURCE" "$DNS_FILE" || exit 81
    cp "$DNS_FILE" "$STAGE/dnsmasq-live.prev" || exit 81
fi
for name in ipset-owned dnsmasq-owned; do
    [ ! -L "$BASE/$name" ] || exit 81
    if [ -f "$BASE/$name" ]; then cp "$BASE/$name" "$STAGE/$name.prev" || exit 81; fi
done
publish_dns() {
    temp=$(mktemp "$DNSMASQ_CONF_DIR/.unblock.XXXXXX") || return 1
    if ! cp "$1" "$temp" || ! chmod 0644 "$temp" || ! mv -f "$temp" "$DNS_FILE"; then
        rm -f "$temp"
        return 1
    fi
}
restart_dns() { /etc/init.d/dnsmasq restart 8>&- 9>&- >/dev/null 2>&1; }
rollback() {
    failed=0
    if [ "$swapped" = 1 ]; then
        if ipset swap unblock_new unblock; then swapped=0; else failed=1; fi
    fi
    if [ "$created_main" = 1 ]; then ipset destroy unblock || failed=1; fi
    if [ "$owned_set" = 1 ] && [ "$swapped" = 0 ]; then ipset destroy unblock_new || failed=1; fi
    for name in $FILES ipset-owned dnsmasq-owned; do restore_file "$name" || failed=1; done
    if [ "$dns_changed" = 1 ]; then
        if [ -f "$STAGE/dnsmasq-live.prev" ]; then
            publish_dns "$STAGE/dnsmasq-live.prev" || failed=1
        else
            rm -f "$DNS_FILE" || failed=1
        fi
        restart_dns || failed=1
    fi
    return "$failed"
}
arm_timeout
changed=1
if ipset list -n unblock >/dev/null 2>&1; then
    [ "$(cat "$BASE/ipset-owned" 2>/dev/null || :)" = "$boot_id" ] || exit 83
    header=$(ipset list -t unblock) || exit 83
    if printf '%s\n' "$header" | grep -Eq '^Header: .*timeout [0-9]+'; then
        ipset @CREATE_NEW@ timeout 86400 || exit 83
        owned_set=1
        adds=$(sed -n 's/^add unblock /add unblock_new /p' "$STAGE/ipset-static.restore.new") || exit 83
    else
        ipset @CREATE_NEW@ || exit 83
        owned_set=1
        adds=$(sed -n 's/^add unblock /add unblock_new /; s/ timeout 0 / /; /^add unblock_new /p' "$STAGE/ipset-static.restore.new") || exit 83
    fi
    if [ -n "$adds" ]; then printf '%s\n' "$adds" | ipset restore || exit 83; fi
    ipset swap unblock_new unblock || exit 83
    swapped=1
else
    if ipset @CREATE_MAIN@ timeout 86400 2>/dev/null; then
        created_main=1
        ipset restore < "$STAGE/ipset-static.restore.new" || exit 83
    else
        ipset @CREATE_MAIN@ || exit 83
        created_main=1
        restore=$(sed 's/ timeout [0-9][0-9]*//g' "$STAGE/ipset-static.restore.new") || exit 83
        printf '%s\n' "$restore" | ipset restore || exit 83
    fi
fi
replace_files || exit 83
printf '%s\n' "$boot_id" > "$BASE/ipset-owned" || exit 83
publish_dns "$DNS_SOURCE" || exit 83
dns_changed=1
printf '%s\n' "$boot_id" > "$BASE/dnsmasq-owned" || exit 83
restart_dns || exit 84
verify_service || exit 84
if [ "$owned_set" = 1 ]; then ipset destroy unblock_new || exit 83; fi
committed=1
printf '%s\n' "$verification"
`)
