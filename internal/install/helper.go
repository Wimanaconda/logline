// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
)

// The helper is the only root code in Logline. It listens on a Unix socket
// that only the engine's group can reach, answers only the engine's
// user and root (the kernel's peer credentials, SO_PEERCRED, checked on
// every connection), and does a few things: say hello, start, stop or
// restart one of the platform's own units, report their state, and
// return the last lines of a unit's journal. Nothing it receives is
// passed to a shell, and it starts no shell itself; the unit name is
// looked up in an allowlist and the line count is an integer.

// ServiceUnits maps the short names the UI and CLI use to units.
var ServiceUnits = map[string]string{
	"engine":     EngineUnit,
	"vector":     VectorUnit,
	"clickhouse": ClickHouseUnit,
	"helper":     HelperUnit,
}

// ServiceNames is ServiceUnits' keys in the order the CLI lists them.
var ServiceNames = []string{"engine", "vector", "clickhouse", "helper"}

// HelperRequest is one line of JSON from the engine or the CLI.
type HelperRequest struct {
	Action string `json:"action"`          // ping, status, start, stop, restart, logs, cluster-apply, tune, license-install (a no-op since 1.9.0), or a registered action (support-bundle)
	Unit   string `json:"unit,omitempty"`  // engine, vector, clickhouse, helper; status with none means every one
	Lines  int    `json:"lines,omitempty"` // logs only
	Data   string `json:"data,omitempty"`  // cluster-apply: the membership document; tune: the overrides; a registered action: its own JSON
	// peer is the uid the kernel gave for the connection, never the
	// request's own word; a registered action reads it (HelperPeerUID).
	peer int
}

type helperPeerKey struct{}

// HelperPeerUID is the uid of the process that asked the helper for the
// action ctx belongs to, from the kernel's peer credentials; -1 outside
// the helper.
func HelperPeerUID(ctx context.Context) int {
	if uid, ok := ctx.Value(helperPeerKey{}).(int); ok {
		return uid
	}
	return -1
}

// HelperActionFunc is an action a package outside this one adds to the
// helper (RegisterHelperAction): it gets the request's data and answers
// with its output, under a context that ends with the action's timeout.
type HelperActionFunc func(ctx context.Context, data string, log *slog.Logger) (string, error)

type registeredAction struct {
	fn      HelperActionFunc
	timeout time.Duration
}

// registeredActions are the actions added before ServeHelper runs; the
// helper command registers them, so no lock is needed.
var registeredActions = map[string]registeredAction{}

// RegisterHelperAction adds an action to the helper before it serves.
// The timeout bounds one run and the connection's deadline; 0 is the
// 30 seconds every built-in action has. A package that needs root for
// one thing (the support bundle reads the units and the journals)
// registers here rather than making this package import it.
func RegisterHelperAction(name string, timeout time.Duration, fn HelperActionFunc) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	registeredActions[name] = registeredAction{fn: fn, timeout: timeout}
}

// showProps are the systemd properties the status action reads.
const showProps = "Id,ActiveState,SubState,MainPID,ExecMainStartTimestamp,NRestarts,Result"

// UnitState is one unit's state as `systemctl show` reports it.
type UnitState struct {
	Name     string // the short name, or the unit when it has none
	Unit     string
	Active   string // active, inactive, failed, activating
	Sub      string // running, dead, exited, auto-restart
	PID      string
	Since    string // ExecMainStartTimestamp, "" when not running
	Restarts string
	Result   string // success, or why it failed
}

// ParseShow reads `systemctl show -p ...` output for one or more units:
// Key=Value lines, units apart by an empty line.
func ParseShow(out string) []UnitState {
	names := map[string]string{}
	for short, unit := range ServiceUnits {
		names[unit] = short
	}
	var all []UnitState
	for _, block := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n\n") {
		var st UnitState
		for _, line := range strings.Split(block, "\n") {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			switch k {
			case "Id":
				st.Unit = v
			case "ActiveState":
				st.Active = v
			case "SubState":
				st.Sub = v
			case "MainPID":
				st.PID = v
			case "ExecMainStartTimestamp":
				st.Since = v
			case "NRestarts":
				st.Restarts = v
			case "Result":
				st.Result = v
			}
		}
		if st.Unit == "" {
			continue
		}
		st.Name = names[st.Unit]
		if st.Name == "" {
			st.Name = st.Unit
		}
		if st.Active != "active" {
			st.Since = ""
		}
		all = append(all, st)
	}
	return all
}

// HelperResponse is the one line of JSON back.
type HelperResponse struct {
	OK     bool   `json:"ok"`
	Output string `json:"output,omitempty"`
	Error  string `json:"error,omitempty"`
}

// helperPeer reads the uid and pid of the process at the other end of a
// connection (SO_PEERCRED on Linux); a test swaps it, since a unit test
// cannot connect as another user.
var helperPeer = socketPeer

// helperPeerAllowed says whether the helper answers a peer: root (an
// operator's `sudo logline ...`, the helper's own jobs) and the engine's
// user, nobody else. Membership of the engine's group reaches the socket
// but gets no answer.
func helperPeerAllowed(uid, engineUID int) bool {
	return uid == 0 || (engineUID > 0 && uid == engineUID)
}

// HelperRefusal is the answer a peer the helper does not serve gets, so
// `logline service` and doctor can say what to do instead.
const HelperRefusal = "refused: the helper answers only the engine's user and root; run the command with sudo"

// ServeHelper runs the helper until ctx ends. It creates the socket's
// directory when missing, replaces a stale socket, and makes the socket
// reachable by the engine's group only; of the group, only the engine's
// user gets an answer.
func ServeHelper(ctx context.Context, socketPath string, log *slog.Logger) error {
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o750); err != nil {
		return err
	}
	_ = os.Remove(socketPath) // best effort: a stale socket from the last run; Listen reports anything else
	l, err := net.Listen("unix", socketPath)
	if err != nil {
		return err
	}
	defer l.Close()
	if err := os.Chmod(socketPath, 0o660); err != nil {
		return err
	}
	engineUID := -1
	if uid, _, err := ids(EngineUser, ""); err == nil {
		engineUID = uid
	} else {
		log.Warn("engine user not found; the helper answers root alone", "user", EngineUser)
	}
	if uid, gid, err := ids("", EngineUser); err == nil {
		// Without these the engine cannot reach the helper; doctor's
		// helper check says so, and this line says why.
		if err := os.Chown(socketPath, uid, gid); err != nil {
			log.Warn("cannot give the socket to the engine's group", "socket", socketPath, "err", err.Error())
		}
		if err := os.Chown(filepath.Dir(socketPath), 0, gid); err != nil {
			log.Warn("cannot give the socket directory to the engine's group", "dir", filepath.Dir(socketPath), "err", err.Error())
		}
	} else {
		log.Warn("engine group not found; the socket is root-only", "group", EngineUser)
	}
	log.Info("helper listening", "socket", socketPath)
	go func() {
		<-ctx.Done()
		l.Close()
	}()
	for {
		conn, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go handleHelperConn(conn, engineUID, log)
	}
}

func handleHelperConn(conn net.Conn, engineUID int, log *slog.Logger) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second)) // best effort: a connection already closed fails the read that follows
	uid, pid, err := helperPeer(conn)
	if err != nil || !helperPeerAllowed(uid, engineUID) {
		why := "not the engine's user or root"
		if err != nil {
			why = err.Error()
		}
		log.Warn("helper refused a connection", "uid", uid, "pid", pid, "why", why)
		// The request is read (a little of it) and dropped, so the peer's
		// write does not meet a closed socket before it reads the answer.
		_, _ = bufio.NewReader(io.LimitReader(conn, 64<<10)).ReadBytes('\n') // best effort: the answer is the same whatever was sent
		data, _ := json.Marshal(HelperResponse{Error: HelperRefusal})        // cannot fail: strings and a bool
		_, _ = conn.Write(append(data, '\n'))                                // best effort: the peer is refused either way
		return
	}
	var req HelperRequest
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return
	}
	resp := HelperResponse{OK: true}
	if err := json.Unmarshal(line, &req); err != nil {
		resp = HelperResponse{Error: "bad request"}
	} else {
		if a, ok := registeredActions[req.Action]; ok {
			// A registered action may take longer than the built-in ones;
			// its deadline is its own.
			_ = conn.SetDeadline(time.Now().Add(a.timeout + 5*time.Second)) // best effort: as above
		} else if req.Action == "cluster-apply" {
			// A node's own new address restarts its ClickHouse (D318-4),
			// which the apply waits for.
			_ = conn.SetDeadline(time.Now().Add(4 * time.Minute)) // best effort: as above
		}
		req.peer = uid
		out, err := runHelperAction(req, log)
		if err != nil {
			resp = HelperResponse{Error: err.Error(), Output: out}
		} else {
			resp.Output = out
		}
	}
	data, _ := json.Marshal(resp)         // cannot fail: strings and a bool
	_, _ = conn.Write(append(data, '\n')) // best effort: a peer that went away gets no answer
}

func runHelperAction(req HelperRequest, log *slog.Logger) (string, error) {
	switch req.Action {
	case "ping":
		return "pong", nil
	case "status":
		units := []string{}
		if req.Unit == "" {
			for _, n := range ServiceNames {
				units = append(units, ServiceUnits[n])
			}
		} else if u, ok := ServiceUnits[req.Unit]; ok {
			units = append(units, u)
		} else {
			return "", fmt.Errorf("unknown service %q", req.Unit)
		}
		out, err := exec.Command("systemctl", append([]string{"show", "-p", showProps}, units...)...).CombinedOutput() // #nosec G204 -- systemctl with the units from the ServiceUnits allowlist as arguments, no shell
		if err != nil {
			return string(out), fmt.Errorf("systemctl show: %v: %s", err, strings.TrimSpace(string(out)))
		}
		return string(out), nil
	case "cluster-apply":
		// The engine's reconciler hands the membership over; the files
		// are rendered here from what root can read, never from the
		// request (docs/CLUSTER.md).
		m, err := cluster.Parse([]byte(req.Data))
		if err != nil {
			return "", err
		}
		changed, err := ApplyMembership(Paths{Root: "/"}, &Sys{Log: &Log{Out: io.Discard}}, m)
		if err != nil {
			return "", err
		}
		if len(changed) == 0 {
			return "nothing changed", nil
		}
		log.Info("cluster membership applied", "changed", strings.Join(changed, ", "))
		return strings.Join(changed, ", "), nil
	case "tune":
		// The Search limits page's overrides (D135-2): only the limit
		// variables, as whole numbers, into engine.local.env; then
		// logline tune in a unit of its own, since it restarts the
		// engine and this helper.
		var over map[string]string
		if err := json.Unmarshal([]byte(req.Data), &over); err != nil {
			return "", fmt.Errorf("bad overrides: %w", err)
		}
		p := Paths{Root: "/"}
		if err := WriteLimitOverrides(p, over); err != nil {
			return "", err
		}
		exe, err := os.Executable()
		if err != nil {
			return "", err
		}
		unit := fmt.Sprintf("logline-tune-%d", time.Now().Unix())
		if err := runLater(unit, exe, "tune", "--yes"); err != nil {
			return "", err
		}
		log.Info("limits overridden; tune scheduled", "unit", unit, "variables", len(over))
		return "tune scheduled as " + unit + "; the services restart", nil
	case "license-install":
		// The License page's install before 1.9.0. Logline needs no
		// license now: nothing is verified or written, and the action
		// answers so for an engine of the previous release that asks
		// during an upgrade. It goes away in 2.0.
		return NoLicenseNote, nil
	case "start", "stop", "restart", "logs":
	default:
		if a, ok := registeredActions[req.Action]; ok {
			ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), helperPeerKey{}, req.peer), a.timeout)
			defer cancel()
			return a.fn(ctx, req.Data, log)
		}
		return "", fmt.Errorf("unknown action %q", req.Action)
	}
	unit, ok := ServiceUnits[req.Unit]
	if !ok {
		return "", fmt.Errorf("unknown service %q", req.Unit)
	}
	switch req.Action {
	case "start", "stop", "restart":
		log.Info(req.Action+" requested", "unit", unit)
		if unit == EngineUnit && req.Action == "restart" || unit == HelperUnit {
			// The engine asked for its own restart, or the helper is told
			// to stop or restart itself: answer first, act in a second.
			if err := runLater(fmt.Sprintf("logline-%s-%d", req.Action, time.Now().UnixNano()), "systemctl", req.Action, unit); err != nil {
				return "", err
			}
			return req.Action + " of " + unit + " scheduled", nil
		}
		out, err := exec.Command("systemctl", req.Action, unit).CombinedOutput() // #nosec G204 -- systemctl with start, stop or restart and a unit from the allowlist as arguments, no shell
		if err != nil {
			return string(out), fmt.Errorf("systemctl %s %s: %v: %s", req.Action, unit, err, strings.TrimSpace(string(out)))
		}
		return map[string]string{"start": "started ", "stop": "stopped ", "restart": "restarted "}[req.Action] + unit, nil
	default:
		n := req.Lines
		if n <= 0 || n > 2000 {
			n = 200
		}
		out, err := exec.Command("journalctl", "-u", unit, "-n", strconv.Itoa(n), "--no-pager", "-o", "short-iso", "--no-hostname").CombinedOutput() // #nosec G204 -- journalctl with an allowlisted unit and a bounded line count as arguments, no shell
		if err != nil {
			return string(out), fmt.Errorf("journalctl: %v: %s", err, strings.TrimSpace(string(out)))
		}
		return string(out), nil
	}
}

// runLater has systemd run a command a second from now in a transient
// unit of its own (systemd-run --on-active), so the helper answers first
// and the command outlives the helper's own restart. The command and its
// arguments reach systemd-run as arguments: no shell.
func runLater(unit, command string, args ...string) error {
	out, err := exec.Command("systemd-run", append([]string{"--on-active=1", "--unit", unit, "--collect", "--quiet", "--", command}, args...)...).CombinedOutput() // #nosec G204 -- systemd-run with the helper's own command (systemctl or this binary) and fixed arguments after "--", no shell
	if err != nil {
		return fmt.Errorf("systemd-run: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// HelperClient talks to the helper from the engine.
type HelperClient struct {
	SocketPath string
}

// ErrNoHelper is returned when the socket is absent: not an installed
// host, or the helper unit is down.
var ErrNoHelper = errors.New("the logline-helper service is not running")

// ErrHelperRefused is returned when the helper answered that it does not
// serve this process: neither the engine's user nor root.
var ErrHelperRefused = errors.New(HelperRefusal)

// Do sends one request and waits for the answer.
func (c HelperClient) Do(ctx context.Context, req HelperRequest) (HelperResponse, error) {
	if _, err := os.Stat(c.SocketPath); err != nil {
		return HelperResponse{}, ErrNoHelper
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.SocketPath)
	if err != nil {
		if strings.Contains(err.Error(), "connection refused") { // stale socket, helper down
			return HelperResponse{}, ErrNoHelper
		}
		return HelperResponse{}, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl) // best effort: a connection already closed fails the write that follows
	} else {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second)) // best effort: as above
	}
	data, _ := json.Marshal(req) // cannot fail: strings and an int
	if _, err := conn.Write(append(data, '\n')); err != nil {
		return HelperResponse{}, err
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return HelperResponse{}, err
	}
	var resp HelperResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return HelperResponse{}, fmt.Errorf("helper: bad reply: %w", err)
	}
	if !resp.OK && resp.Error == HelperRefusal {
		return resp, ErrHelperRefused
	}
	return resp, nil
}

// Restart asks for a service restart; name is engine, vector, clickhouse
// or helper.
func (c HelperClient) Restart(ctx context.Context, name string) (string, error) {
	return c.Control(ctx, "restart", name)
}

// Control starts, stops or restarts a service (action start, stop or
// restart).
func (c HelperClient) Control(ctx context.Context, action, name string) (string, error) {
	resp, err := c.Do(ctx, HelperRequest{Action: action, Unit: name})
	if err != nil {
		return "", err
	}
	if !resp.OK {
		return resp.Output, errors.New(resp.Error)
	}
	return resp.Output, nil
}

// Tune hands the Search limits page's overrides to the helper, which
// writes them and runs logline tune (D135-2).
func (c HelperClient) Tune(ctx context.Context, over map[string]string) (string, error) {
	data, err := json.Marshal(over)
	if err != nil {
		return "", err
	}
	resp, err := c.Do(ctx, HelperRequest{Action: "tune", Data: string(data)})
	if err != nil {
		return "", err
	}
	if !resp.OK {
		return resp.Output, errors.New(resp.Error)
	}
	return resp.Output, nil
}

// Status reports the state of one service, or of every one with name "".
func (c HelperClient) Status(ctx context.Context, name string) ([]UnitState, error) {
	resp, err := c.Do(ctx, HelperRequest{Action: "status", Unit: name})
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, errors.New(resp.Error)
	}
	return ParseShow(resp.Output), nil
}

// Logs returns the last n journal lines of a service.
func (c HelperClient) Logs(ctx context.Context, name string, n int) (string, error) {
	resp, err := c.Do(ctx, HelperRequest{Action: "logs", Unit: name, Lines: n})
	if err != nil {
		return "", err
	}
	if !resp.OK {
		return resp.Output, errors.New(resp.Error)
	}
	return resp.Output, nil
}

// Ping reports whether the helper answers.
func (c HelperClient) Ping(ctx context.Context) error {
	resp, err := c.Do(ctx, HelperRequest{Action: "ping"})
	if err != nil {
		return err
	}
	if !resp.OK || resp.Output != "pong" {
		return errors.New("helper: unexpected reply")
	}
	return nil
}

// NoLicenseNote is the one line every license command, flag and
// endpoint kept for compatibility answers with since 1.9.0.
const NoLicenseNote = "Logline is open source under the Apache License 2.0 since 1.9.0 and needs no license; `logline license` does nothing and goes away in 2.0."
