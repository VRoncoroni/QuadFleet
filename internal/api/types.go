// Package api defines the JSON wire types shared by the host agent, the SSH
// wrapper and the central control plane.
package api

import (
	"encoding/json"
	"time"
)

// Health is returned by the agent health endpoint and the SSH wrapper
// "health" command.
type Health struct {
	Status       string   `json:"status"`
	Version      string   `json:"version"`
	Hostname     string   `json:"hostname"`
	Mode         string   `json:"mode"`
	AllowedUsers []string `json:"allowed_users"`
}

// UserList lists the Linux accounts an agent is allowed to manage.
type UserList struct {
	Host  string   `json:"host"`
	Users []string `json:"users"`
}

// Unit is the summary of a Quadlet-generated systemd unit.
type Unit struct {
	UnitName           string  `json:"unit_name"`
	QuadletFile        string  `json:"quadlet_file"`
	QuadletPath        string  `json:"quadlet_path,omitempty"`
	Kind               string  `json:"kind"`
	Description        string  `json:"description,omitempty"`
	LoadState          string  `json:"load_state"`
	ActiveState        string  `json:"active_state"`
	SubState           string  `json:"sub_state"`
	UnitFileState      string  `json:"unit_file_state,omitempty"`
	MainPID            int     `json:"main_pid"`
	MemoryCurrentBytes *uint64 `json:"memory_current_bytes,omitempty"`
	CPUUsageNSec       *uint64 `json:"cpu_usage_nsec,omitempty"`
	UptimeSeconds      *int64  `json:"uptime_seconds,omitempty"`
	NRestarts          *int    `json:"n_restarts,omitempty"`
	ExecMainStatus     *int    `json:"exec_main_status,omitempty"`
	ActiveEnterTime    string  `json:"active_enter_timestamp,omitempty"`
	Result             string  `json:"result,omitempty"`
}

// UnitList is the response of the unit listing endpoint.
type UnitList struct {
	Host      string `json:"host"`
	LinuxUser string `json:"linux_user"`
	Units     []Unit `json:"units"`
}

// UnitDetail is the detailed status of one unit.
type UnitDetail struct {
	Host       string            `json:"host"`
	LinuxUser  string            `json:"linux_user"`
	Unit       Unit              `json:"unit"`
	Properties map[string]string `json:"properties"`
}

// UnitConfig holds the Quadlet source file and the generated systemd unit.
type UnitConfig struct {
	Host          string `json:"host"`
	LinuxUser     string `json:"linux_user"`
	UnitName      string `json:"unit_name"`
	QuadletFile   string `json:"quadlet_file"`
	QuadletPath   string `json:"quadlet_path"`
	QuadletSource string `json:"quadlet_source"`
	GeneratedUnit string `json:"generated_unit"`
}

// Inspect holds the raw `podman inspect` documents of the unit containers.
type Inspect struct {
	Host       string            `json:"host"`
	LinuxUser  string            `json:"linux_user"`
	UnitName   string            `json:"unit_name"`
	Containers []json.RawMessage `json:"containers"`
}

// LogQuery holds the journal filtering options.
type LogQuery struct {
	Lines    int    `json:"lines"`
	Since    string `json:"since,omitempty"`
	Priority string `json:"priority,omitempty"`
}

// LogEntry is a single journal record.
type LogEntry struct {
	Timestamp  time.Time `json:"timestamp"`
	Priority   int       `json:"priority"`
	Message    string    `json:"message"`
	PID        string    `json:"pid,omitempty"`
	Identifier string    `json:"identifier,omitempty"`
}

// Logs is the response of the logs endpoint.
type Logs struct {
	Host      string     `json:"host"`
	LinuxUser string     `json:"linux_user"`
	UnitName  string     `json:"unit_name"`
	Entries   []LogEntry `json:"entries"`
}

// ActionRequest is the body of a lifecycle action request.
type ActionRequest struct {
	Action string `json:"action"`
}

// ActionResult is returned after a lifecycle action or a daemon-reload.
type ActionResult struct {
	Host      string `json:"host"`
	LinuxUser string `json:"linux_user"`
	UnitName  string `json:"unit_name,omitempty"`
	Action    string `json:"action"`
	Success   bool   `json:"success"`
	Output    string `json:"output,omitempty"`
	Unit      *Unit  `json:"unit,omitempty"`
}
