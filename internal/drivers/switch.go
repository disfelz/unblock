package drivers

import (
	"github.com/disfelz/unblock/internal/transport"
)

// Reuse the same locks, file snapshots, signal traps and service restart as classic domain changes.
func ServerSwitchScript(base, stage, runBin, version string, ram int) string {
	header := "#!/bin/sh\nset -eu\numask 077\nPATH=/usr/sbin:/sbin:/usr/bin:/bin\nexport PATH\nBASE=" + transport.ShellQuote(base) + "\nSTAGE=" + transport.ShellQuote(stage) + "\nRUN_BIN=" + transport.ShellQuote(runBin) + "\nVERSION=" + transport.ShellQuote(version) + "\nFILES='config.json rules-up.sh'\n"
	body := "strict_checks=1\n" + domainTransaction + domainMemoryEnv(ram) + `
[ -x "$RUN_BIN" ] && [ ! -L "$RUN_BIN" ] || exit 82
"$RUN_BIN" version | head -n 1 | grep -Fxq "sing-box version $VERSION" || exit 82
cmp -s "$BASE/rules-up.sh" "$STAGE/rules-up.sh.expected" || exit 81
chmod 0700 "$STAGE/rules-up.sh.new" || exit 82
` + classicDomainUpdate
	return header + body
}
