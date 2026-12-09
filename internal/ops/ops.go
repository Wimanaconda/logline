// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package ops runs the operator's root steps for the Settings pages
// (docs/SETTINGS.md, "Steps through the helper"): a backup now, a
// restore after its dry run, the backup target and passphrase, how many
// backups the host keeps, a tune, and the cluster's bundle, rebalance
// and upgrade check. Each is a `logline` command the CLI documents: the
// page names a step and its fields, the engine passes them to the root
// helper, and the helper turns them into the command's arguments from an
// allowlist (never a shell, every value as --flag=value), starts the
// command as a job in a systemd unit of its own, and answers with the
// job. The page polls the job's output, so a closed tab stops nothing and
// a restart of the engine or the helper does not either; the output is
// the CLI's own, refusals included, word for word.
package ops

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/release"
)

// Params are a step's fields as the page sends them: strings, a box as
// "true" or "".
type Params map[string]string

func (p Params) on(k string) bool { return p[k] == "true" || p[k] == "1" || p[k] == "on" }

// secretArg is a value that never goes on the command line or into the
// job's record: the runner writes it to a root-only file in the job's
// directory, passes the file's path as Flag, and removes it when the
// command ends.
type secretArg struct {
	Flag  string // --secret-key-file, --password-file, --key-file, --from
	Value string
}

// plan is what a step runs: the arguments after `logline`; each secret's
// file follows them as --flag=<file>.
type plan struct {
	Args    []string
	Secrets []secretArg
}

// Op is one step the pages may ask for.
type Op struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	// Changes says the step changes the host; one such step runs at a
	// time, and its start and end are audited as a change.
	Changes bool `json:"changes"`
	// JSON says the command prints JSON on standard output, which the
	// job keeps apart for the page to read.
	JSON bool `json:"json"`
	// Secret names the fields that are secrets: never stored, never
	// audited, never shown back.
	Secret []string `json:"-"`
	// Preview names the dry run that must have passed, for the same
	// node and address, within PreviewFor before this step starts (the
	// cluster's changes to a node, D318-5).
	Preview string `json:"preview,omitempty"`
	// Release says the step reaches the release server, logline.cloud
	// or the GitHub releases of ClickHouse and Vector: its job is given
	// the release server and the proxies (PassEnv) the helper or the
	// engine has, since a job's unit inherits neither's environment.
	Release bool `json:"-"`
	build   func(p Params) (plan, error)
}

// PreviewFor is how long a passed preview lets its change start.
const PreviewFor = time.Hour

var (
	backupNameRE = regexp.MustCompile(`^(logline|pre-restore|pre-upgrade)-\d{8}T\d{6}Z$`)
	bucketRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,62}$`)
	regionRE     = regexp.MustCompile(`^[a-z0-9-]{0,32}$`)
	accessKeyRE  = regexp.MustCompile(`^[A-Za-z0-9+/=_.-]{1,256}$`)
	hostRE       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$`)
	userRE       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}$`)
	hostKeyRE    = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/=]{20,100}$`)
	nodeRE       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)
	backupTimeRE = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
)

func flagArg(name, value string) string { return "--" + name + "=" + value }

// cleanText refuses control characters and a leading dash in a value
// the CLI takes as a flag's value or a positional argument.
func cleanText(field, v string, max int) error {
	if len(v) > max {
		return fmt.Errorf("%s is longer than %d characters", field, max)
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s holds a control character", field)
		}
	}
	if strings.HasPrefix(v, "-") {
		return fmt.Errorf("%s cannot start with -", field)
	}
	return nil
}

func absPath(field, v string) error {
	if err := cleanText(field, v, 4096); err != nil {
		return err
	}
	if c := path.Clean(v); !strings.HasPrefix(v, "/") || (c != v && c+"/" != v) {
		return fmt.Errorf("%s must be an absolute path, such as /mnt/backups", field)
	}
	return nil
}

func profileArg(p Params) ([]string, error) {
	switch v := p["profile"]; v {
	case "":
		return nil, nil
	case "auto", "small", "medium", "large":
		return []string{flagArg("profile", v)}, nil
	default:
		return nil, fmt.Errorf("the profile is small, medium, large or auto")
	}
}

func restoreArgs(p Params, dryRun bool) (plan, error) {
	name := p["name"]
	if !backupNameRE.MatchString(name) {
		return plan{}, fmt.Errorf("%q is not a backup's name (logline-YYYYMMDDTHHMMSSZ, as the list shows)", name)
	}
	// A restore through the helper never puts back the system
	// configuration (F-417-6, D417-25): the engine may have chosen the
	// target and the passphrase the archive came through. The dry run
	// says the same, so the page shows what the restore will do.
	args := []string{"restore", "--keep-system-config"}
	if dryRun {
		args = append(args, "--dry-run")
	} else {
		if p["confirm"] != name {
			return plan{}, fmt.Errorf("type the backup's name, %s, to confirm the restore", name)
		}
		args = append(args, "--yes")
	}
	if p.on("from_remote") {
		args = append(args, "--from-remote")
	}
	if p.on("files_only") {
		args = append(args, "--no-clickhouse")
	}
	return plan{Args: append(args, name)}, nil
}

func targetSet(p Params) (plan, error) {
	pl := plan{Args: []string{"backup", "target", "set"}}
	add := func(name, v string) { pl.Args = append(pl.Args, flagArg(name, v)) }
	switch p["type"] {
	case "s3":
		add("type", "s3")
		if !bucketRE.MatchString(p["bucket"]) {
			return plan{}, fmt.Errorf("the bucket: lowercase letters, digits, dots and dashes, 2 to 63 characters")
		}
		add("bucket", p["bucket"])
		if v := strings.Trim(p["prefix"], "/"); v != "" {
			if err := cleanText("the prefix", v, 512); err != nil {
				return plan{}, err
			}
			if strings.Contains(v, "..") {
				return plan{}, fmt.Errorf("the prefix cannot hold ..")
			}
			add("prefix", v)
		}
		if v := p["endpoint"]; v != "" {
			u, err := url.Parse(v)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || strings.HasPrefix(v, "-") {
				return plan{}, fmt.Errorf("the endpoint is a URL with its scheme and host, such as https://s3.eu-west-1.amazonaws.com or http://10.0.0.5:9000")
			}
			add("endpoint", v)
		}
		if v := p["region"]; v != "" {
			if !regionRE.MatchString(v) {
				return plan{}, fmt.Errorf("the region: lowercase letters, digits and dashes, such as eu-west-1")
			}
			add("region", v)
		}
		if !accessKeyRE.MatchString(p["access_key"]) {
			return plan{}, fmt.Errorf("the access key id is missing or holds characters an access key does not")
		}
		add("access-key", p["access_key"])
		if p["secret_key"] == "" {
			return plan{}, fmt.Errorf("the secret key is missing; it is stored with the master key and never shown again")
		}
		pl.Secrets = append(pl.Secrets, secretArg{Flag: "secret-key-file", Value: p["secret_key"]})
	case "path":
		add("type", "path")
		if err := absPath("the directory", p["path"]); err != nil {
			return plan{}, err
		}
		add("path", p["path"])
	case "sftp":
		add("type", "sftp")
		if !hostRE.MatchString(p["host"]) {
			return plan{}, fmt.Errorf("the host is a name or an address")
		}
		add("host", p["host"])
		if v := p["port"]; v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 65535 {
				return plan{}, fmt.Errorf("the port is 1 to 65535")
			}
			add("port", v)
		}
		if !userRE.MatchString(p["user"]) {
			return plan{}, fmt.Errorf("the account on the other host is missing or not a user name")
		}
		add("user", p["user"])
		if err := absPath("the directory on the other host", p["path"]); err != nil {
			return plan{}, err
		}
		add("path", p["path"])
		if v := strings.TrimSpace(p["host_key"]); v != "" {
			if !hostKeyRE.MatchString(v) {
				return plan{}, fmt.Errorf("the host key is its fingerprint, SHA256:..., as the first try prints it")
			}
			add("host-key", v)
		}
		switch {
		case p["private_key"] != "":
			pl.Secrets = append(pl.Secrets, secretArg{Flag: "key-file", Value: p["private_key"]})
		case p["password"] != "":
			pl.Secrets = append(pl.Secrets, secretArg{Flag: "password-file", Value: p["password"]})
		default:
			return plan{}, fmt.Errorf("how to sign in: the account's private key, or its password")
		}
	default:
		return plan{}, fmt.Errorf("the kind of target is s3, path or sftp")
	}
	if p.on("files_only") {
		pl.Args = append(pl.Args, "--no-clickhouse")
	}
	return pl, nil
}

func fixed(args ...string) func(Params) (plan, error) {
	return func(Params) (plan, error) { return plan{Args: args}, nil }
}

var registry = []Op{
	{Name: "backup", Title: "Back up now", Changes: true, build: func(p Params) (plan, error) {
		args := []string{"backup"}
		if p.on("files_only") {
			args = append(args, "--no-clickhouse")
		}
		if p.on("full") {
			args = append(args, "--full")
		}
		if p.on("local_only") {
			args = append(args, "--local-only")
		}
		return plan{Args: args}, nil
	}},
	{Name: "backup-list-remote", Title: "List the backups at the target", JSON: true, build: fixed("backup", "list", "--remote", "--json")},
	{Name: "backup-target-show", Title: "Show the backup target", JSON: true, build: fixed("backup", "target", "show", "--json")},
	{Name: "backup-target-set", Title: "Set the backup target", Changes: true, Secret: []string{"secret_key", "password", "private_key"}, build: targetSet},
	// The form's Test: set's checks, the nightly backup's sandbox too for
	// a directory on the host, and nothing stored.
	{Name: "backup-target-try", Title: "Test a backup target before saving it", Secret: []string{"secret_key", "password", "private_key"}, build: func(p Params) (plan, error) {
		pl, err := targetSet(p)
		if err != nil {
			return plan{}, err
		}
		pl.Args = append(pl.Args, "--test")
		return pl, nil
	}},
	{Name: "backup-target-test", Title: "Test the backup target", build: fixed("backup", "target", "test")},
	{Name: "backup-seal", Title: "Seal the newest backup at the target", Changes: true, build: func(p Params) (plan, error) {
		args := []string{"backup", "seal"}
		if v := p["name"]; v != "" {
			if !backupNameRE.MatchString(v) {
				return plan{}, fmt.Errorf("%q is not a backup's name (logline-YYYYMMDDTHHMMSSZ, as the list shows)", v)
			}
			args = append(args, v)
		}
		return plan{Args: args}, nil
	}},
	{Name: "backup-verify", Title: "Verify a backup", build: func(p Params) (plan, error) {
		name := p["name"]
		if !backupNameRE.MatchString(name) {
			return plan{}, fmt.Errorf("%q is not a backup's name (logline-YYYYMMDDTHHMMSSZ, as the list shows)", name)
		}
		args := []string{"backup", "verify"}
		if p.on("remote") {
			args = append(args, "--remote")
		}
		return plan{Args: append(args, name)}, nil
	}},
	{Name: "backup-schedule", Title: "Change when the nightly backup runs", Changes: true, build: func(p Params) (plan, error) {
		at := strings.TrimSpace(p["at"])
		if !backupTimeRE.MatchString(at) {
			return plan{}, fmt.Errorf("the time is HH:MM, 24-hour, the host's local time, such as 02:30")
		}
		return plan{Args: []string{"backup", "schedule", at}}, nil
	}},
	{Name: "backup-target-none", Title: "Keep backups on this host", Changes: true, build: fixed("backup", "target", "none")},
	{Name: "backup-target-clear", Title: "Forget the backup target", Changes: true, build: fixed("backup", "target", "clear")},
	{Name: "backup-passphrase-status", Title: "The backup passphrase", build: fixed("backup", "passphrase", "status")},
	{Name: "backup-passphrase-generate", Title: "Generate a backup passphrase", Changes: true, build: func(p Params) (plan, error) {
		args := []string{"backup", "passphrase", "generate"}
		if p.on("replace") {
			args = append(args, "--replace")
		}
		return plan{Args: args}, nil
	}},
	{Name: "backup-passphrase-set", Title: "Set the backup passphrase", Changes: true, Secret: []string{"passphrase"}, build: func(p Params) (plan, error) {
		if strings.TrimSpace(p["passphrase"]) == "" {
			return plan{}, fmt.Errorf("the passphrase file is empty")
		}
		if len(p["passphrase"]) > 4096 {
			return plan{}, fmt.Errorf("the passphrase file is larger than 4 KiB")
		}
		args := []string{"backup", "passphrase", "set"}
		if p.on("replace") {
			args = append(args, "--replace")
		}
		return plan{Args: args, Secrets: []secretArg{{Flag: "from", Value: p["passphrase"]}}}, nil
	}},
	{Name: "backup-keep", Title: "Change how many backups this host keeps", Changes: true, build: func(p Params) (plan, error) {
		n, err := strconv.Atoi(p["keep"])
		if err != nil || n < 1 || n > 365 {
			return plan{}, fmt.Errorf("keep 1 to 365 nightly backups")
		}
		return plan{Args: []string{"backup", "keep", strconv.Itoa(n)}}, nil
	}},
	{Name: "restore-check", Title: "Restore: dry run", build: func(p Params) (plan, error) { return restoreArgs(p, true) }},
	{Name: "restore", Title: "Restore", Changes: true, build: func(p Params) (plan, error) { return restoreArgs(p, false) }},
	{Name: "tune-plan", Title: "Tune: what would change", JSON: true, build: func(p Params) (plan, error) {
		prof, err := profileArg(p)
		if err != nil {
			return plan{}, err
		}
		return plan{Args: append([]string{"tune", "--dry-run", "--json"}, prof...)}, nil
	}},
	{Name: "tune", Title: "Tune", Changes: true, build: func(p Params) (plan, error) {
		prof, err := profileArg(p)
		if err != nil {
			return plan{}, err
		}
		return plan{Args: append([]string{"tune", "--yes"}, prof...)}, nil
	}},
	{Name: "cluster-status", Title: "Cluster status", build: fixed("cluster", "status")},
	{Name: "upgrade-check", Title: "Upgrade check on this node", build: fixed("upgrade", "--check")},
	// The upgrade from the page (docs/decisions/UPGRADE-UI.md): a
	// release fetched or uploaded and staged, its check, the upgrade
	// after a check of the same version passed and the version typed,
	// and the rollback the same way.
	{Name: "upgrade-fetch", Release: true, Title: "Fetch a release from logline.cloud", Changes: true, build: func(p Params) (plan, error) {
		switch v := p["version"]; {
		case v == "" || v == "latest":
			return plan{Args: []string{"upgrade", "fetch"}}, nil
		case release.ValidVersion(v):
			return plan{Args: []string{"upgrade", "fetch", flagArg("version", v)}}, nil
		default:
			return plan{}, fmt.Errorf("%q is not a release version, such as 1.4.1", v)
		}
	}},
	{Name: "upgrade-stage", Release: true, Title: "Stage an uploaded release", Changes: true, build: func(p Params) (plan, error) {
		if !release.ValidUploadID(p["upload"]) {
			return plan{}, fmt.Errorf("%q is not an upload's id", p["upload"])
		}
		args := []string{"upgrade", "stage", flagArg("upload", p["upload"])}
		if v := p["version"]; v != "" {
			if !release.ValidVersion(v) {
				return plan{}, fmt.Errorf("%q is not a release version, such as 1.4.1", v)
			}
			args = append(args, flagArg("version", v))
		}
		return plan{Args: args}, nil
	}},
	{Name: "upgrade-staged-check", Release: true, Title: "Upgrade: the check", JSON: true, build: func(p Params) (plan, error) { return upgradeArgs(p, true) }},
	{Name: "upgrade", Release: true, Title: "Upgrade", Changes: true, Preview: "upgrade-staged-check", build: func(p Params) (plan, error) { return upgradeArgs(p, false) }},
	{Name: "upgrade-rollback-check", Release: true, Title: "Roll back: the check", JSON: true, build: func(p Params) (plan, error) { return rollbackArgs(p, true) }},
	{Name: "upgrade-rollback", Release: true, Title: "Roll back the upgrade", Changes: true, Preview: "upgrade-rollback-check", build: func(p Params) (plan, error) { return rollbackArgs(p, false) }},
	{Name: "cluster-bundle", Title: "Make a join bundle", Changes: true, build: func(p Params) (plan, error) {
		ip := net.ParseIP(p["for"])
		if ip == nil {
			return plan{}, fmt.Errorf("the new host's private address is an IP address, such as 10.0.0.12")
		}
		args := []string{"cluster", "bundle", flagArg("for", ip.String()), flagArg("out", BundlePath(ip.String()))}
		switch p["kind"] {
		case "", "replica":
			if v := p["shard"]; v != "" {
				n, err := strconv.Atoi(v)
				if err != nil || n < 1 || n > 1000 {
					return plan{}, fmt.Errorf("the shard is a number from 1")
				}
				args = append(args, flagArg("shard", v))
			}
		case "new-shard":
			args = append(args, "--new-shard")
		case "ingest":
			args = append(args, "--ingest")
		default:
			return plan{}, fmt.Errorf("the new node is a replica, the first node of a new shard, or an ingest node")
		}
		return plan{Args: args}, nil
	}},
	{Name: "cluster-remove-check", Title: "Remove a node: preview", JSON: true, build: changeArgs(cluster.ActionRemove, true)},
	{Name: "cluster-remove", Title: "Remove a node", Changes: true, Preview: "cluster-remove-check", build: changeArgs(cluster.ActionRemove, false)},
	{Name: "cluster-drain-check", Title: "Drain a node: preview", JSON: true, build: changeArgs(cluster.ActionDrain, true)},
	{Name: "cluster-drain", Title: "Drain a node", Changes: true, Preview: "cluster-drain-check", build: changeArgs(cluster.ActionDrain, false)},
	{Name: "cluster-undrain-check", Title: "Return a node to service: preview", JSON: true, build: changeArgs(cluster.ActionUndrain, true)},
	{Name: "cluster-undrain", Title: "Return a node to service", Changes: true, Preview: "cluster-undrain-check", build: changeArgs(cluster.ActionUndrain, false)},
	{Name: "cluster-set-address-check", Title: "Change a node's address: preview", JSON: true, build: changeArgs(cluster.ActionSetAddress, true)},
	{Name: "cluster-set-address", Title: "Change a node's address", Changes: true, Preview: "cluster-set-address-check", build: changeArgs(cluster.ActionSetAddress, false)},
	// The witness's upgrade from the Cluster page (#330): this node relays
	// the step through Keeper and hands the witness the release it
	// staged; the witness checks its own refusals, as every node does.
	{Name: "cluster-witness-upgrade", Release: true, Title: "Upgrade the witness", Changes: true, JSON: true, build: witnessArgs},
	{Name: "cluster-remove-shard-check", Title: "Remove a shard: preview", JSON: true, build: func(p Params) (plan, error) { return removeShardArgs(p, true) }},
	{Name: "cluster-remove-shard", Title: "Remove a shard", Changes: true, Preview: "cluster-remove-shard-check", build: func(p Params) (plan, error) { return removeShardArgs(p, false) }},
	{Name: "cluster-bundle-cancel-check", Title: "Cancel a join bundle: preview", JSON: true, build: func(p Params) (plan, error) { return cancelBundleArgs(p, true) }},
	{Name: "cluster-bundle-cancel", Title: "Cancel a join bundle", Changes: true, Preview: "cluster-bundle-cancel-check", build: func(p Params) (plan, error) { return cancelBundleArgs(p, false) }},
	// The encryption of the cluster's own traffic (docs/CLUSTER.md,
	// "Encrypting the cluster's own traffic"): the status, each step's
	// preview, the step after the step's name is typed, the rotation and
	// a witness's certificate file.
	{Name: "cluster-tls-status", Title: "Cluster TLS: status", JSON: true, build: fixed("cluster", "tls", "status", "--json")},
	{Name: "cluster-tls-enable-check", Title: "Cluster TLS: the next step's preview", JSON: true, build: fixed("cluster", "tls", "enable", "--dry-run", "--json")},
	{Name: "cluster-tls-enable", Title: "Cluster TLS: the next step", Changes: true, Preview: "cluster-tls-enable-check", build: func(p Params) (plan, error) { return tlsStepArgs(p, "enable") }},
	{Name: "cluster-tls-disable-check", Title: "Cluster TLS: the step back's preview", JSON: true, build: fixed("cluster", "tls", "disable", "--dry-run", "--json")},
	{Name: "cluster-tls-disable", Title: "Cluster TLS: a step back", Changes: true, Preview: "cluster-tls-disable-check", build: func(p Params) (plan, error) { return tlsStepArgs(p, "disable") }},
	{Name: "cluster-tls-rotate", Title: "Cluster TLS: rotate the certificates", Changes: true, build: fixed("cluster", "tls", "rotate", "--yes")},
	{Name: "cluster-tls-bundle", Title: "Cluster TLS: a witness's certificate file", Changes: true, build: func(p Params) (plan, error) {
		if err := cluster.ValidName(p["node"]); err != nil {
			return plan{}, fmt.Errorf("the witness: %w", err)
		}
		return plan{Args: []string{"cluster", "tls", "bundle", flagArg("for", p["node"])}}, nil
	}},
	{Name: "rebalance-check", Title: "Rebalance: dry run", build: func(p Params) (plan, error) { return rebalanceArgs(p, true) }},
	{Name: "rebalance", Title: "Rebalance", Changes: true, build: func(p Params) (plan, error) { return rebalanceArgs(p, false) }},
}

// changeArgs builds a change to a node (docs/CLUSTER.md, "Removing a
// node, draining it, changing its address"): the node by name and, for
// set-address, the new address; the preview prints the plan as JSON, and
// the change itself takes a confirm that is the node's name.
func changeArgs(a cluster.Action, preview bool) func(Params) (plan, error) {
	return func(p Params) (plan, error) {
		node := p["node"]
		if err := cluster.ValidName(node); err != nil {
			return plan{}, fmt.Errorf("the node: %w", err)
		}
		args := []string{"cluster", string(a), node}
		if a == cluster.ActionSetAddress {
			ip := net.ParseIP(strings.TrimSpace(p["addr"]))
			if ip == nil {
				return plan{}, fmt.Errorf("the new address is an IP address, such as 10.0.0.21")
			}
			args = append(args, ip.String())
		}
		if preview {
			return plan{Args: append(args, "--dry-run", "--json")}, nil
		}
		if p["confirm"] != node {
			return plan{}, fmt.Errorf("type the node's name, %s, to confirm", node)
		}
		return plan{Args: append(args, "--yes")}, nil
	}
}

// tlsSteps are the TLS steps' names, enable's and disable's.
var tlsSteps = map[string][]string{
	"enable":  {cluster.StepCerts, cluster.StepKeeper, cluster.StepClients, cluster.StepStrict},
	"disable": {cluster.StepStrictOff, cluster.StepClientsOff, cluster.StepKeeperOff, cluster.StepCertsOff},
}

// tlsStepArgs builds a TLS step from the page: the step its preview
// showed, confirmed by typing that step's name; the command refuses when
// the cluster's next step has become another.
func tlsStepArgs(p Params, way string) (plan, error) {
	step := p["step"]
	known := false
	for _, s := range tlsSteps[way] {
		known = known || s == step
	}
	if !known {
		return plan{}, fmt.Errorf("the step is one of %s", strings.Join(tlsSteps[way], ", "))
	}
	if p["confirm"] != step {
		return plan{}, fmt.Errorf("type the step's name, %s, to confirm", step)
	}
	return plan{Args: []string{"cluster", "tls", way, flagArg("step", step), "--yes"}}, nil
}

var requestRE = regexp.MustCompile(`^[0-9A-Za-z-]{8,64}$`)

// witnessArgs relays a step to the witness (#330): the witness by name,
// the step, the version (none for a rollback's first check), force and
// the agreement as for a node, and the page's request id; the version
// typed is the confirm of an upgrade and a rollback.
func witnessArgs(p Params) (plan, error) {
	if err := cluster.ValidName(p["node"]); err != nil {
		return plan{}, fmt.Errorf("the witness: %w", err)
	}
	step, v := p["step"], p["version"]
	switch step {
	case "check", "upgrade", "rollback-check", "rollback":
	default:
		return plan{}, fmt.Errorf("the step is check, upgrade, rollback-check or rollback")
	}
	if !(step == "rollback-check" && v == "") && !release.ValidVersion(v) {
		return plan{}, fmt.Errorf("%q is not a release version, such as 1.4.1", v)
	}
	if (step == "upgrade" || step == "rollback") && p["confirm"] != v {
		return plan{}, fmt.Errorf("type the version, %s, to confirm", v)
	}
	if !requestRE.MatchString(p["request"]) {
		return plan{}, fmt.Errorf("the request's id is missing")
	}
	args := []string{"cluster", "witness-upgrade", flagArg("node", p["node"]), flagArg("step", step), flagArg("request", p["request"])}
	if v != "" {
		args = append(args, flagArg("version", v))
	}
	if p.on("force") && (step == "check" || step == "upgrade") {
		args = append(args, "--force")
	}
	if p.on("accept_license") && step == "upgrade" {
		args = append(args, "--accept-license")
	}
	return plan{Args: args}, nil
}

// removeShardArgs is a shard's removal (#327) or its preview: the shard
// by number in the node field, and for the removal a confirm that is
// shard-N.
func removeShardArgs(p Params, preview bool) (plan, error) {
	n, err := cluster.ParseShard(p["node"])
	if err != nil || n > 1000 || p["node"] != strconv.Itoa(n) {
		return plan{}, fmt.Errorf("the shard is its number, such as 2")
	}
	args := []string{"cluster", "remove-shard", strconv.Itoa(n)}
	if preview {
		return plan{Args: append(args, "--dry-run", "--json")}, nil
	}
	if p["confirm"] != cluster.ShardName(n) {
		return plan{}, fmt.Errorf("type %s to confirm", cluster.ShardName(n))
	}
	return plan{Args: append(args, "--yes")}, nil
}

// cancelBundleArgs cancels the join bundle made for an address (#328),
// or previews it; the confirm is the address.
func cancelBundleArgs(p Params, preview bool) (plan, error) {
	ip := net.ParseIP(strings.TrimSpace(p["addr"]))
	if ip == nil || p["node"] != "" {
		return plan{}, fmt.Errorf("the bundle is named by the address it was made for, such as 10.0.0.12")
	}
	args := []string{"cluster", "bundle", flagArg("cancel", ip.String())}
	if preview {
		return plan{Args: append(args, "--dry-run", "--json")}, nil
	}
	if strings.TrimSpace(p["confirm"]) != ip.String() {
		return plan{}, fmt.Errorf("type the address, %s, to confirm", ip)
	}
	return plan{Args: append(args, "--yes")}, nil
}

func rebalanceArgs(p Params, dryRun bool) (plan, error) {
	args := []string{"cluster", "rebalance"}
	if dryRun {
		args = append(args, "--dry-run")
	}
	if v := p["host"]; v != "" {
		if !nodeRE.MatchString(v) {
			return plan{}, fmt.Errorf("the host is a host name as the events carry it")
		}
		args = append(args, flagArg("host", v))
	}
	return plan{Args: args}, nil
}

// upgradeArgs is the check of a staged release or its upgrade: the
// version, and for the upgrade the version typed; force passes the
// cluster's order refusals, and accept_license passes --accept-license,
// which a release since 1.9.0 takes and ignores (there is no agreement to
// accept), for the page of a release before it. A job never downgrades: `upgrade --staged` refuses
// an older release when LOGLINE_ACTOR says the page asked, force or not
// (#415), and says to run it from a shell.
func upgradeArgs(p Params, check bool) (plan, error) {
	v := p["version"]
	if !release.ValidVersion(v) {
		return plan{}, fmt.Errorf("%q is not a release version, such as 1.4.1", v)
	}
	args := []string{"upgrade", flagArg("staged", v)}
	if check {
		args = append(args, "--check", "--json")
	} else {
		if p["confirm"] != v {
			return plan{}, fmt.Errorf("type the version, %s, to confirm the upgrade", v)
		}
		args = append(args, "--yes")
		if p.on("accept_license") {
			args = append(args, "--accept-license")
		}
	}
	if p.on("force") {
		args = append(args, "--force")
	}
	return plan{Args: args}, nil
}

// rollbackArgs is the rollback's check or the rollback: the version it
// goes back to, which the rollback refuses to differ (--expect), and for
// the rollback that version typed.
func rollbackArgs(p Params, check bool) (plan, error) {
	v := p["version"]
	if check && v == "" {
		// The Cluster page asks a node before it knows where the node
		// goes back to; the check says.
		return plan{Args: []string{"upgrade", "--rollback", "--check", "--json"}}, nil
	}
	if !release.ValidVersion(v) {
		return plan{}, fmt.Errorf("%q is not a release version, such as 1.4.0", v)
	}
	if check {
		return plan{Args: []string{"upgrade", "--rollback", "--check", "--json", flagArg("expect", v)}}, nil
	}
	if p["confirm"] != v {
		return plan{}, fmt.Errorf("type the version, %s, to confirm the rollback", v)
	}
	return plan{Args: []string{"upgrade", "--rollback", "--yes", flagArg("expect", v)}}, nil
}

// BundlePath is where a bundle made from the page is written: root's
// home, as docs/CLUSTER.md does it, named by the new host's address.
func BundlePath(addr string) string {
	return "/root/join-" + strings.NewReplacer(":", "-", ".", "-").Replace(addr) + ".json"
}

// Lookup finds a step by name.
func Lookup(name string) (Op, bool) {
	for _, o := range registry {
		if o.Name == name {
			return o, true
		}
	}
	return Op{}, false
}

// All lists the steps by name.
func All() []Op {
	out := append([]Op(nil), registry...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Destructive says whether the step, with these fields, is one the
// helper records in its own log before it starts it (D-SEC-7): a
// restore, a passphrase replaced, a node or a shard removed, an upgrade
// past its refusals with --force.
func (o Op) Destructive(p Params) bool {
	switch o.Name {
	case "restore", "cluster-remove", "cluster-remove-shard", "cluster-tls-enable", "cluster-tls-disable":
		return true
	case "backup-passphrase-generate", "backup-passphrase-set":
		return p.on("replace")
	case "upgrade", "cluster-witness-upgrade":
		return p.on("force")
	}
	return false
}

// Check says whether the fields make a valid step, with the reason the
// page shows when they do not; it is what the engine answers 400 with
// before it asks the helper, and the helper checks again.
func (o Op) Check(p Params) error {
	_, err := o.build(p)
	return err
}

// Public is the fields without the secrets: what the job records, the
// audit log carries and the page shows.
func (o Op) Public(p Params) Params {
	out := Params{}
	for k, v := range p {
		secret := false
		for _, s := range o.Secret {
			if s == k {
				secret = true
			}
		}
		if k == "confirm" {
			continue
		}
		if secret {
			if v != "" {
				out[k] = "(set)"
			}
			continue
		}
		out[k] = v
	}
	return out
}

// Command is the step's command line as the page shows it, a secret's
// file as <secret file>.
func (o Op) Command(p Params) (string, error) {
	pl, err := o.build(p)
	if err != nil {
		return "", err
	}
	return "logline " + strings.Join(pl.shown(), " "), nil
}

// shown is the arguments with the secrets' flags as the job records them.
func (pl plan) shown() []string {
	out := make([]string, 0, len(pl.Args)+len(pl.Secrets))
	for _, a := range pl.Args {
		out = append(out, shellWord(a))
	}
	for _, s := range pl.Secrets {
		out = append(out, flagArg(s.Flag, "<secret file>"))
	}
	return out
}

// shellSpecial are the characters a shell reads in an unquoted word.
const shellSpecial = " \t\n'\"\\$!*?[]{}()<>|;&#~" + "`"

// shellWord is an argument as a shell takes it back, for the command a
// job shows: a value with a space or a character the shell reads is put
// in single quotes (after the "=" of a --flag=value), so a command
// copied from the page runs as the job ran. The job itself never goes
// through a shell.
func shellWord(a string) string {
	if a == "" || !strings.ContainsAny(a, shellSpecial) {
		return a
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	if strings.HasPrefix(a, "--") {
		if i := strings.IndexByte(a, '='); i > 0 && !strings.ContainsAny(a[:i], shellSpecial) {
			return a[:i+1] + quote(a[i+1:])
		}
	}
	return quote(a)
}
