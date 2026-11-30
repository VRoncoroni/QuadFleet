package hostops

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/vroncoroni/quadfleet/internal/api"
)

// summaryProperties are the properties requested to build a Unit summary.
var summaryProperties = []string{
	"Id", "Description", "LoadState", "ActiveState", "SubState", "UnitFileState",
	"MainPID", "MemoryCurrent", "CPUUsageNSec", "ActiveEnterTimestamp",
	"ActiveEnterTimestampMonotonic", "NRestarts", "ExecMainStatus", "Result",
}

// ParseShow parses the output of `systemctl show` for one or more units.
// Blocks are separated by empty lines.
func ParseShow(out []byte) []map[string]string {
	var blocks []map[string]string
	cur := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 8<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if len(cur) > 0 {
				blocks = append(blocks, cur)
				cur = map[string]string{}
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		cur[k] = v
	}
	if len(cur) > 0 {
		blocks = append(blocks, cur)
	}
	return blocks
}

func parseUint(v string) *uint64 {
	if v == "" || v == "[not set]" || v == "infinity" {
		return nil
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil || n == ^uint64(0) {
		return nil
	}
	return &n
}

func parseInt(v string) *int {
	n, err := strconv.Atoi(v)
	if err != nil {
		return nil
	}
	return &n
}

// UnitFromProperties builds a Unit summary. monoNow is the current
// CLOCK_MONOTONIC value, used to compute the uptime.
func UnitFromProperties(p map[string]string, q QuadletFile, monoNow time.Duration) api.Unit {
	u := api.Unit{
		UnitName:        q.ServiceName,
		QuadletFile:     q.Name,
		QuadletPath:     q.Path,
		Kind:            q.Kind,
		Description:     p["Description"],
		LoadState:       p["LoadState"],
		ActiveState:     p["ActiveState"],
		SubState:        p["SubState"],
		UnitFileState:   p["UnitFileState"],
		ActiveEnterTime: p["ActiveEnterTimestamp"],
		Result:          p["Result"],
	}
	if pid, err := strconv.Atoi(p["MainPID"]); err == nil {
		u.MainPID = pid
	}
	u.MemoryCurrentBytes = parseUint(p["MemoryCurrent"])
	u.CPUUsageNSec = parseUint(p["CPUUsageNSec"])
	u.NRestarts = parseInt(p["NRestarts"])
	u.ExecMainStatus = parseInt(p["ExecMainStatus"])
	if u.ActiveState == "active" || u.ActiveState == "reloading" {
		if enter := parseUint(p["ActiveEnterTimestampMonotonic"]); enter != nil && *enter > 0 && monoNow > 0 {
			up := int64(monoNow/time.Microsecond) - int64(*enter) // #nosec G115 -- monotonic microseconds fit in int64
			if up >= 0 {
				secs := up / 1_000_000
				u.UptimeSeconds = &secs
			}
		}
	}
	if u.LoadState == "" {
		u.LoadState = "not-found"
	}
	if u.ActiveState == "" {
		u.ActiveState = "inactive"
	}
	return u
}

// journalRecord is the subset of journalctl JSON fields we use. MESSAGE can
// be a string, an array of bytes or null.
type journalRecord struct {
	Realtime   string          `json:"__REALTIME_TIMESTAMP"`
	Priority   string          `json:"PRIORITY"`
	Message    json.RawMessage `json:"MESSAGE"`
	PID        string          `json:"_PID"`
	Identifier string          `json:"SYSLOG_IDENTIFIER"`
}

func decodeMessage(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var b []byte
	var ints []int
	if err := json.Unmarshal(raw, &ints); err == nil {
		b = make([]byte, 0, len(ints))
		for _, i := range ints {
			b = append(b, byte(i)) // #nosec G115 -- journal byte arrays hold 0-255 values
		}
		return strings.ToValidUTF8(string(b), "�")
	}
	return string(raw)
}

// ParseJournal parses `journalctl --output=json` output (one object per line).
func ParseJournal(out []byte) []api.LogEntry {
	entries := []api.LogEntry{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 16<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var rec journalRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		e := api.LogEntry{
			Message:    decodeMessage(rec.Message),
			PID:        rec.PID,
			Identifier: rec.Identifier,
			Priority:   6,
		}
		if us, err := strconv.ParseInt(rec.Realtime, 10, 64); err == nil {
			e.Timestamp = time.UnixMicro(us).UTC()
		}
		if p, err := strconv.Atoi(rec.Priority); err == nil {
			e.Priority = p
		}
		entries = append(entries, e)
	}
	return entries
}
