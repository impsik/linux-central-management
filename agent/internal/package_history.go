package internal

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type PatchEvidence struct {
	Package       string `json:"package"`
	Arch          string `json:"arch"`
	Before        string `json:"before"`
	After         string `json:"after"`
	InstalledUnix int64  `json:"installed_unix"`
	Source        string `json:"source"`
	SourcePackage string `json:"source_package,omitempty"`
	CVE           string `json:"cve,omitempty"`
	FixedVersion  string `json:"fixed_version,omitempty"`
}

type PackageHistoryEvent struct {
	Package        string `json:"package"`
	Arch           string `json:"arch"`
	Action         string `json:"action"`
	Before         string `json:"before,omitempty"`
	After          string `json:"after,omitempty"`
	OccurredUnix   int64  `json:"occurred_unix"`
	Source         string `json:"source"`
	TransactionID  string `json:"transaction_id,omitempty"`
	TransactionRef string `json:"transaction_ref,omitempty"`
	Initiator      string `json:"initiator,omitempty"`
	Dependency     bool   `json:"dependency,omitempty"`
}

func upgradeEvidence(events []PackageHistoryEvent, sourceNames map[string]string) []PatchEvidence {
	var evidence []PatchEvidence
	for _, event := range events {
		if event.Action == "upgrade" && event.Before != "" && event.Before != event.After {
			evidence = append(evidence, PatchEvidence{
				Package: event.Package, Arch: event.Arch, Before: event.Before, After: event.After,
				InstalledUnix: event.OccurredUnix, Source: event.Source,
				SourcePackage: sourceNames[event.Package+":"+event.Arch],
			})
		}
	}
	return evidence
}

var logRotation = regexp.MustCompile(`^\.([0-9]+)(?:\.gz)?$`)

func historyLogFiles(path string) []string {
	files, _ := filepath.Glob(path + "*")
	order := func(name string) int {
		if name == path {
			return 0
		}
		m := logRotation.FindStringSubmatch(strings.TrimPrefix(name, path))
		if m == nil {
			return -1
		}
		num, _ := strconv.Atoi(m[1])
		return num
	}
	files = slices.DeleteFunc(files, func(name string) bool { return order(name) < 0 })
	slices.SortStableFunc(files, func(a, b string) int { return order(b) - order(a) })
	return files
}

func scanHistoryLog(ctx context.Context, path string, visit func(string)) error {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil // logrotate may have moved the file since listing.
	}
	if err != nil {
		return err
	}
	defer file.Close()
	var reader io.Reader = file
	if strings.HasSuffix(path, ".gz") {
		compressed, err := gzip.NewReader(file)
		if err != nil {
			return err
		}
		defer compressed.Close()
		reader = compressed
	}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 4<<20)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		visit(scanner.Text())
	}
	return scanner.Err()
}

const localLogTime = "2006-01-02 15:04:05"

type aptTransaction struct {
	start, end     time.Time
	source, action string
	initiator      string
	dependency     bool
}

type debTransition struct {
	name, before, after string
}

var aptHistoryItem = regexp.MustCompile(`([^ ,()]+) \(([^ ,()]+)(?:, ([^ ,()]+))?\)`)
var aptRequestedBy = regexp.MustCompile(`^([^\s()]+)\s+\([0-9]+\)$`)
var debBinNMU = regexp.MustCompile(`\+b[0-9]+$`)

func collectAptAttribution(ctx context.Context, aptLog string, loc *time.Location) (map[debTransition][]aptTransaction, error) {
	index := make(map[debTransition][]aptTransaction)
	for _, path := range historyLogFiles(aptLog) {
		var tx aptTransaction
		type aptChange struct {
			action     string
			dependency bool
		}
		changes := make(map[debTransition]aptChange)
		err := scanHistoryLog(ctx, path, func(line string) {
			field, value, _ := strings.Cut(line, ":")
			switch field {
			case "Start-Date":
				tx = aptTransaction{source: "apt"}
				tx.start, _ = time.ParseInLocation(localLogTime, strings.Join(strings.Fields(value), " "), loc)
				clear(changes)
			case "Commandline":
				args := strings.Fields(value)
				if len(args) == 0 {
					return
				}
				switch filepath.Base(args[0]) {
				case "apt-get", "apt", "unattended-upgrade", "unattended-upgrades":
					tx.source = filepath.Base(args[0])
				}
			case "Requested-By":
				if match := aptRequestedBy.FindStringSubmatch(strings.TrimSpace(value)); match != nil {
					tx.initiator = match[1]
				}
			case "Upgrade", "Downgrade", "Install", "Remove", "Purge", "Reinstall":
				for _, m := range aptHistoryItem.FindAllStringSubmatch(value, -1) {
					change := debTransition{m[1], m[2], m[3]}
					action := strings.ToLower(field)
					switch field {
					case "Install":
						change.before, change.after = "", m[2]
					case "Remove", "Purge":
						action, change.after = "remove", ""
					case "Reinstall":
						change.after = m[2]
					}
					changes[change] = aptChange{action, field == "Install" && m[3] == "automatic"}
				}
			case "End-Date":
				tx.end, _ = time.ParseInLocation(localLogTime, strings.Join(strings.Fields(value), " "), loc)
				if !tx.start.IsZero() && !tx.end.Before(tx.start) {
					for change, detail := range changes {
						entry := tx
						entry.action, entry.dependency = detail.action, detail.dependency
						index[change] = append(index[change], entry)
						// APT may name architecture-independent packages using the host architecture.
						if name, _, ok := strings.Cut(change.name, ":"); ok {
							change.name = name
							index[change] = append(index[change], entry)
						}
					}
				}
				tx = aptTransaction{}
				clear(changes)
			}
		})
		if err != nil {
			return nil, err
		}
	}
	return index, nil
}

func collectDebPackageHistory(ctx context.Context, dpkgLog, aptLog string, loc *time.Location) ([]PackageHistoryEvent, error) {
	attribution, err := collectAptAttribution(ctx, aptLog, loc)
	if err != nil {
		return nil, err
	}
	var events []PackageHistoryEvent
	type pendingChange struct {
		debTransition
		action string
	}
	pending := make(map[string]pendingChange)
	for _, path := range historyLogFiles(dpkgLog) {
		err := scanHistoryLog(ctx, path, func(line string) {
			f := strings.Fields(line)
			if len(f) != 6 {
				return
			}
			switch f[2] {
			case "upgrade", "install", "remove", "disappear":
				before, after, action := f[4], f[5], f[2]
				switch {
				case action == "remove" || action == "disappear":
					action, after = "remove", ""
				case before == "<none>":
					action, before = "install", ""
				case before == after:
					action = "reinstall"
				default:
					action = "upgrade"
				}
				pending[f[3]] = pendingChange{debTransition{f[3], before, after}, action}
			case "status":
				change, ok := pending[f[4]]
				if !ok {
					return
				}
				complete := (f[3] == "installed" && change.after == f[5]) ||
					(change.action == "remove" && (f[3] == "config-files" || f[3] == "not-installed"))
				if !complete {
					return
				}
				delete(pending, f[4])
				stamp, err := time.ParseInLocation(localLogTime, f[0]+" "+f[1], loc)
				if err != nil {
					return
				}
				event := PackageHistoryEvent{
					Before: change.before, After: change.after, Action: change.action,
					Source: "dpkg", OccurredUnix: stamp.Unix(),
				}
				name, arch, _ := strings.Cut(change.name, ":")
				event.Package, event.Arch = name, arch
				matches := attribution[change.debTransition]
				if arch == "all" && len(matches) == 0 {
					matches = attribution[debTransition{name, change.before, change.after}]
				}
				for _, tx := range matches {
					if !stamp.Before(tx.start) && !stamp.After(tx.end) &&
						(tx.action == event.Action || tx.action == "downgrade" && event.Action == "upgrade") {
						event.Source, event.Action = tx.source, tx.action
						event.Initiator, event.Dependency = tx.initiator, tx.dependency
						event.TransactionRef = strconv.FormatInt(tx.start.Unix(), 10) + ":" + strconv.FormatInt(tx.end.Unix(), 10)
						break
					}
				}
				events = append(events, event)
			}
		})
		if err != nil {
			return nil, err
		}
	}
	return events, nil
}

func debSourceNames(ctx context.Context) map[string]string {
	out, _ := exec.CommandContext(ctx, "dpkg-query", "-W", "-f", "${Package}:${Architecture}|${Version}|${source:Package}|${source:Version}\n").Output()
	result := make(map[string]string)
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Split(line, "|")
		// Debian's binary-only rebuild suffix does not change the source version.
		if len(f) == 4 && debBinNMU.ReplaceAllString(f[1], "") == f[3] {
			result[f[0]] = f[2]
		}
	}
	return result
}

func CollectPackageHistory(ctx context.Context, manager string) ([]PackageHistoryEvent, []PatchEvidence, error) {
	switch manager {
	case "dpkg":
		var sources map[string]string
		if readOSReleaseMap()["ID"] == "debian" {
			sources = debSourceNames(ctx)
		}
		events, err := collectDebPackageHistory(ctx, "/var/log/dpkg.log", "/var/log/apt/history.log", time.Local)
		return events, upgradeEvidence(events, sources), err
	case "rpm":
		return collectDnfPackageHistory(ctx)
	default:
		return nil, nil, nil
	}
}
