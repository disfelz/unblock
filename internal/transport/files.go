package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
)

var ErrFileMissing = errors.New("удалённый файл отсутствует")
var ErrFileTooLarge = errors.New("удалённый файл превышает лимит")
var fileMode = regexp.MustCompile(`^0[0-7]{3}$`)

func validPath(p string) bool {
	return strings.HasPrefix(p, "/") && p != "/" && path.Clean(p) == p && !strings.ContainsAny(p, "\x00\r\n")
}

// WriteFile streams bytes over stdin. The destination is published only after
// the whole stream has passed the remote integrity check.
func (c *Client) WriteFile(ctx context.Context, remotePath string, data []byte, mode string, onProgress func(sent, total int64)) error {
	return c.writeFile(ctx, remotePath, data, mode, onProgress, "", true)
}

// WaitForPilotLock acts on an already-open fd 9. BusyBox flock supports -n
// and -x but lacks util-linux's -w. Bound the wait in the calling shell.
const WaitForPilotLock = `
attempt=0
while ! flock -n -x 9 2>/dev/null; do
    [ "$attempt" -lt 12 ] || exit 52
    sleep 1
    attempt=$((attempt + 1))
done
`

// WriteOwnedFile serializes a staged write with teardown and checks the owner after locking.
func (c *Client) WriteOwnedFile(ctx context.Context, remotePath string, data []byte, mode string, onProgress func(int64, int64), lease string, owner []byte) error {
	if !validPath(lease) || len(owner) == 0 || len(owner) > 4096 {
		return errors.New("недопустимый владелец пилотного каталога")
	}
	lock := ShellQuote(lease + "/lock")
	guard := "[ -r " + lock + " ] || exit 51\nexec 9< " + lock + "\n" + WaitForPilotLock +
		"[ \"$(cat " + ShellQuote(lease+"/owner.json") + " 2>/dev/null || :)\" = " + ShellQuote(string(owner)) + " ] || exit 53\n"
	return c.writeFile(ctx, remotePath, data, mode, onProgress, guard, false)
}

func (c *Client) writeFile(ctx context.Context, remotePath string, data []byte, mode string, onProgress func(int64, int64), guard string, mkdir bool) error {
	if !validPath(remotePath) || !fileMode.MatchString(mode) {
		return errors.New("недопустимый путь или режим файла")
	}
	parent := ""
	if mkdir {
		parent = "mkdir -p " + ShellQuote(path.Dir(remotePath))
	}
	cmd := fmt.Sprintf(`set -eu
umask 077
dst=%s
tmp="$dst.tmp.$$"
%s%s
(set -C; : > "$tmp") || exit 54
trap 'rm -f "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
cat > "$tmp" || exit 55
if command -v sha256sum >/dev/null 2>&1; then
 sum=$(sha256sum < "$tmp") || exit 56
 [ "${sum%%%% *}" = %x ] || exit 57
else
 size=$(wc -c < "$tmp") || exit 56
 [ "$size" -eq %d ] || exit 57
fi
chmod %s "$tmp" || exit 58
mv -f "$tmp" "$dst" || exit 59
`, ShellQuote(remotePath), guard, parent, sha256.Sum256(data), len(data), mode)
	input := &progressReader{r: bytes.NewReader(data), total: int64(len(data)), notify: onProgress}
	result, err := c.Run(ctx, cmd, input)
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return uploadError(result.ExitCode)
	}
	if onProgress != nil {
		onProgress(input.total, input.total)
	}
	return nil
}

func uploadError(code int) error {
	var detail string
	switch code {
	case 51:
		detail = "файл блокировки недоступен"
	case 52:
		detail = "не удалось захватить flock"
	case 53:
		detail = "запись владельца пилота не совпала"
	case 54:
		detail = "не удалось создать временный файл"
	case 55:
		detail = "запись SSH-потока оборвалась"
	case 56:
		detail = "не удалось вычислить SHA-256 или размер файла"
	case 57:
		detail = "SHA-256 или размер не совпал"
	case 58:
		detail = "chmod временного файла завершился ошибкой"
	case 59:
		detail = "не удалось перенести файл на целевой путь"
	default:
		detail = "удалённая запись завершилась ошибкой"
	}
	return fmt.Errorf("%s (код %d)", detail, code)
}

type progressReader struct {
	r           io.Reader
	sent, total int64
	notify      func(int64, int64)
}

func (r *progressReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p[:min(len(p), 32<<10)])
	r.sent += int64(n)
	if n > 0 && r.notify != nil && r.sent < r.total {
		r.notify(r.sent, r.total)
	}
	return n, err
}

// SSH channels already preserve binary data. head keeps the raw fallback
// bounded on the router as well as on the client.
func (c *Client) ReadFile(ctx context.Context, remotePath string, maxBytes int) ([]byte, error) {
	if !validPath(remotePath) || maxBytes < 0 || maxBytes > 1<<20 {
		return nil, errors.New("недопустимый путь или лимит чтения")
	}
	cmd := fmt.Sprintf(`p=%s
if [ ! -e "$p" ] && [ ! -L "$p" ]; then exit 44; fi
[ -f "$p" ] && [ ! -L "$p" ] || exit 45
if command -v base64 >/dev/null 2>&1 && (set -o pipefail) 2>/dev/null; then
    set -o pipefail
    data=$(head -c %d "$p" | base64) || exit 45
    printf '%%s' "$data"
    exit 46
fi
exec head -c %d "$p"
`, ShellQuote(remotePath), maxBytes+1, maxBytes+1)
	res, err := c.run(ctx, cmd, nil, 2*(maxBytes+1)+64)
	if err != nil {
		return nil, err
	}
	if res.ExitCode == 44 {
		return nil, ErrFileMissing
	}
	if res.ExitCode == 46 {
		decoded, err := base64.StdEncoding.DecodeString(res.Stdout)
		if err != nil {
			return nil, errors.New("ответ base64 повреждён")
		}
		res.Stdout = string(decoded)
	} else if res.ExitCode != 0 {
		return nil, errors.New("удалённый файл недоступен для чтения")
	}
	if len(res.Stdout) > maxBytes {
		return nil, ErrFileTooLarge
	}
	return []byte(res.Stdout), nil
}
