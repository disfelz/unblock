package probe

import (
	"path"
	"regexp"
	"strings"
)

var safeDnsmasqDir = regexp.MustCompile(`^/(tmp|etc|var/etc|opt/etc|jffs)(/[A-Za-z0-9._-]+)+$`)

func dnsmasqConfDir(raw string) string {
	dir := strings.TrimSpace(raw)
	if ValidDnsmasqConfDir(dir) {
		return dir
	}
	return ""
}

// ValidDnsmasqConfDir accepts canonical absolute paths under router config roots.
func ValidDnsmasqConfDir(dir string) bool {
	return path.Clean(dir) == dir && safeDnsmasqDir.MatchString(dir)
}

const dnsmasqDirectoryProbe = `
dnsmasq_dirs() {
    # Prefer the configuration and command-line include directories of a running daemon.
    for pid in $(pidof dnsmasq 2>/dev/null); do
        args=$(tr '\000' '\n' < "/proc/$pid/cmdline" 2>/dev/null) || continue
        printf '%s\n' "$args" | awk '
            /^--conf-dir=/ { sub(/^--conf-dir=/,""); print }
            /^-7$/ || /^--conf-dir$/ { if (getline>0) print }
            /^-7./ { sub(/^-7/,""); print }
        '
        cfg=$(printf '%s\n' "$args" | awk '
            /^--conf-file=/ { sub(/^--conf-file=/,""); print; exit }
            /^-C$/ || /^--conf-file$/ { if (getline>0) print; exit }
            /^-C./ { sub(/^-C/,""); print; exit }
        ')
        case "$cfg" in
            '') cfg=/etc/dnsmasq.conf ;;
        esac
        [ -f "$cfg" ] && awk '/^[[:space:]]*conf-dir[[:space:]]*=/ { sub(/^[^=]*=[[:space:]]*/, ""); print }' "$cfg"
    done
}
if [ -x /etc/init.d/dnsmasq ]; then
    dirs=$(dnsmasq_dirs)
    if [ -z "$dirs" ]; then
        dirs=$(for cfg in /var/etc/dnsmasq.conf* /etc/dnsmasq.conf; do
            [ -f "$cfg" ] && awk '/^[[:space:]]*conf-dir[[:space:]]*=/ { sub(/^[^=]*=[[:space:]]*/, ""); print }' "$cfg"
        done)
        if [ -z "$dirs" ] && [ -d /tmp/dnsmasq.d ]; then dirs=/tmp/dnsmasq.d; fi
    fi
    printf '%s\n' "$dirs" | while IFS= read -r entry; do
        dir=${entry%%,*}
        case "$entry" in
            *,*)
                # Only accept a filter that explicitly includes .conf.
                [ "${entry#*,}" = '*.conf' ] || continue ;;
        esac
        if [ -d "$dir" ]; then printf '%s\n' "$dir"; break; fi
    done
fi
`
