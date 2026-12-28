package finding

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Exposure states. None of them says whether the vulnerable code itself runs.
const (
	// RuntimeRunning: a process runs or has loaded a file of the component.
	RuntimeRunning = "running"
	// RuntimeNotObserved: every process was readable and none used the component at
	// the moment of the scan. That is not the same as safe: it may start later.
	RuntimeNotObserved = "not-observed"
	// RuntimeUnknown: it could not be determined.
	RuntimeUnknown = "unknown"
)

// Exposure is what was observed on the running system about a finding's component.
type Exposure struct {
	State string `json:"state"`
	// Processes are process names; arguments are never read.
	Processes  []string   `json:"processes,omitempty"`
	Services   []string   `json:"services,omitempty"`
	Containers []string   `json:"containers,omitempty"`
	Listeners  []Listener `json:"listeners,omitempty"`
	// RestartPending means a process still runs a file that was since replaced.
	RestartPending bool   `json:"restartPending,omitempty"`
	Detail         string `json:"detail,omitempty"`
}

// Listener is a socket waiting for connections or datagrams. Its scope is read from
// the bind address only: whether a firewall or router lets anyone reach it is not
// known.
type Listener struct {
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	// Scope is loopback, all-interfaces or address.
	Scope     string `json:"scope"`
	Process   string `json:"process,omitempty"`
	Service   string `json:"service,omitempty"`
	Container string `json:"container,omitempty"`
	// Via is executable or library: how the component is part of the process.
	Via string `json:"via,omitempty"`
}

// Runtime summarizes the running system at the moment of a scan.
type Runtime struct {
	Processes int `json:"processes"`
	// Unreadable processes belong to other users; what they run is unknown.
	Unreadable int        `json:"unreadable"`
	Listeners  []Listener `json:"listeners"`
}

func (l Listener) describe() string {
	s := fmt.Sprintf("%s %s (%s)", l.Protocol, net.JoinHostPort(l.Address, strconv.Itoa(l.Port)), l.Scope)
	switch {
	case l.Process == "":
		return s + " by an unreadable process"
	case l.Service != "":
		return s + " by " + l.Process + " in " + l.Service
	}
	return s + " by " + l.Process
}

func (e Exposure) describe() string {
	parts := []string{e.State}
	if len(e.Processes) > 0 {
		parts = append(parts, "processes "+strings.Join(e.Processes, ", "))
	}
	for _, l := range e.Listeners {
		parts = append(parts, "listens on "+l.describe()+" via "+l.Via)
	}
	if e.RestartPending {
		parts = append(parts, "restart pending: a replaced file is still in use")
	}
	if e.Detail != "" {
		parts = append(parts, e.Detail)
	}
	return strings.Join(parts, "; ")
}
