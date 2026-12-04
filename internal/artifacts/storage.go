package artifacts

import (
	"bytes"
	"compress/gzip"
	"fmt"

	"github.com/disfelz/unblock/internal/probe"
)

type StorageStrategy string

const (
	PersistentRaw  StorageStrategy = "persistent_raw"
	PersistentGzip StorageStrategy = "persistent_gz_to_tmp"
	TmpPilot       StorageStrategy = "tmp_pilot_only"
)

type Placement struct {
	Strategy StorageStrategy
	Data     []byte
	Warning  string
}

func (e Engine) Place(p *probe.DevicePassport, raw []byte) (Placement, error) {
	rawMB := mib(len(raw))
	if p.TotalRAMMB >= e.MinRAM && p.PersistentFreeMB >= rawMB+2 {
		return Placement{Strategy: PersistentRaw, Data: raw}, nil
	}
	var buf bytes.Buffer
	writer, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	_, err := writer.Write(raw)
	if closeErr := writer.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return Placement{}, err
	}
	if p.TotalRAMMB >= e.MinRAM && p.TmpFreeMB >= rawMB+4 {
		if p.HasGzip && p.PersistentFreeMB >= mib(buf.Len())+2 {
			return Placement{PersistentGzip, buf.Bytes(), "Движок распаковывается в /tmp и использует оперативную память."}, nil
		}
		return Placement{TmpPilot, raw, "Пилот целиком размещается в /tmp и исчезает при перезагрузке."}, nil
	}
	return Placement{}, fmt.Errorf("места или RAM для пилота недостаточно: ELF %d байт, gzip %d байт, постоянный раздел %d МиБ, /tmp %d МиБ, RAM %d МиБ при минимуме %d МиБ", len(raw), buf.Len(), p.PersistentFreeMB, p.TmpFreeMB, p.TotalRAMMB, e.MinRAM)
}
func mib(n int) int { return (n + (1 << 20) - 1) / (1 << 20) }
