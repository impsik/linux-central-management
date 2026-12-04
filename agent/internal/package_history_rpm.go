package internal

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type rpmNEVRA struct {
	name, version, arch string
}

var rpmHistoryNEVRA = regexp.MustCompile(`^([a-zA-Z0-9+._-]+)-([A-Za-z0-9:._+~^%]+-[A-Za-z0-9._+~^%]+)\.([A-Za-z0-9_]+)$`)

func parseHistoryNEVRA(value string) (rpmNEVRA, bool) {
	match := rpmHistoryNEVRA.FindStringSubmatch(value)
	if match == nil {
		return rpmNEVRA{}, false
	}
	return rpmNEVRA{match[1], match[2], match[3]}, true
}

type rpmHistoryItem struct {
	Action string `json:"action"`
	NEVRA  string `json:"nevra"`
	Reason string `json:"reason"`
}

func rpmTransactionEvents(id int, stamp int64, source, initiator string, packages []rpmHistoryItem) []PackageHistoryEvent {
	old := make(map[[2]string]rpmNEVRA)
	updates := make(map[[2]string]bool)
	for _, item := range packages {
		pkg, ok := parseHistoryNEVRA(item.NEVRA)
		if !ok {
			continue
		}
		key := [2]string{pkg.name, pkg.arch}
		switch item.Action {
		case "Upgraded", "Downgraded", "Reinstalled", "Replaced":
			old[key] = pkg
		case "Upgrade", "Downgrade", "Reinstall":
			updates[key] = true
		}
	}
	var events []PackageHistoryEvent
	for _, item := range packages {
		pkg, ok := parseHistoryNEVRA(item.NEVRA)
		if !ok {
			continue
		}
		key := [2]string{pkg.name, pkg.arch}
		event := PackageHistoryEvent{
			Package: pkg.name, Arch: pkg.arch, OccurredUnix: stamp, Source: source,
			TransactionID: strconv.Itoa(id), Initiator: initiator,
		}
		switch item.Action {
		case "Install", "Dep-Install", "Obsolete", "Obsoleting":
			event.Action, event.After = "install", pkg.version
			reason := strings.NewReplacer(" ", "", "-", "", "_", "").Replace(strings.ToLower(item.Reason))
			event.Dependency = item.Action == "Dep-Install" || reason == "dependency" || reason == "weakdependency"
		case "Replaced":
			if updates[key] {
				continue
			}
			event.Action, event.Before = "remove", pkg.version
		case "Remove", "Removed", "Erase", "Erased", "Obsoleted":
			event.Action, event.Before = "remove", pkg.version
		case "Upgrade", "Downgrade", "Reinstall":
			event.Action = strings.ToLower(item.Action)
			event.Before, event.After = old[key].version, pkg.version
			if event.Action == "reinstall" && event.Before == "" {
				event.Before = event.After
			}
		default:
			continue
		}
		events = append(events, event)
	}
	return events
}

func dnfHistorySource(command string) string {
	for _, word := range strings.Fields(command) {
		name := filepath.Base(word)
		if name == "dnf-automatic" || strings.HasPrefix(name, "dnf-automatic-") {
			return "dnf-automatic"
		}
	}
	return "dnf"
}

func parseDnfHistory(output string) []PackageHistoryEvent {
	var events []PackageHistoryEvent
	var id int
	var stamp time.Time
	var success, readingPackages bool
	source, initiator := "dnf", ""
	var packages []rpmHistoryItem

	flush := func() {
		if success && id > 0 && !stamp.IsZero() {
			events = append(events, rpmTransactionEvents(id, stamp.Unix(), source, initiator, packages)...)
		}
		stamp, success, readingPackages, source = time.Time{}, false, false, "dnf"
		initiator = ""
		packages = nil
	}
	for _, line := range strings.Split(output, "\n") {
		heading, value, _ := strings.Cut(line, ":")
		switch strings.TrimSpace(heading) {
		case "Transaction ID":
			flush()
			id, _ = strconv.Atoi(strings.TrimSpace(value))
		case "End time":
			date, _, _ := strings.Cut(value, "(")
			stamp, _ = time.Parse(time.ANSIC, strings.TrimSpace(date))
		case "Return-Code":
			success = strings.TrimSpace(value) == "Success"
		case "Command Line":
			source = dnfHistorySource(value)
		case "User", "Login user":
			if _, name, found := strings.Cut(value, "<"); found {
				name, _, _ = strings.Cut(name, ">")
				if name != "unset" && name != "unknown" {
					initiator = strings.TrimSpace(name)
				}
			}
		case "Packages Altered":
			readingPackages = true
		case "Scriptlet output", "Errors":
			readingPackages = false
		default:
			if readingPackages && strings.HasPrefix(line, "    ") {
				if f := strings.Fields(line); len(f) >= 2 {
					packages = append(packages, rpmHistoryItem{Action: f[0], NEVRA: f[1]})
				}
			}
		}
	}
	flush()
	return events
}

func parseDnfHistoryJSON(output string) ([]PackageHistoryEvent, error) {
	var transactions []struct {
		ID          int              `json:"id"`
		End         int64            `json:"end_time"`
		Status      string           `json:"status"`
		UID         *uint64          `json:"user_id"`
		Description string           `json:"description"`
		Packages    []rpmHistoryItem `json:"packages"`
	}
	if err := json.Unmarshal([]byte(output), &transactions); err != nil {
		return nil, err
	}
	var events []PackageHistoryEvent
	users := make(map[uint64]string)
	for _, tx := range transactions {
		if tx.ID > 0 && tx.End > 0 && strings.EqualFold(tx.Status, "Ok") {
			initiator := ""
			if tx.UID != nil && *tx.UID < 4294967295 { // libdnf uses UINT32_MAX for an unset login UID.
				uid := *tx.UID
				name, known := users[uid]
				if !known {
					id := strconv.FormatUint(uid, 10)
					name = "UID " + id
					if account, err := user.LookupId(id); err == nil {
						name = account.Username
					}
					users[uid] = name
				}
				initiator = name
			}
			events = append(events, rpmTransactionEvents(tx.ID, tx.End, dnfHistorySource(tx.Description), initiator, tx.Packages)...)
		}
	}
	return events, nil
}

// The DNF4 CLI text omits package reasons. Use its installed Python bindings
// to read the same transaction history with dependency and login-UID metadata.
const dnf4HistoryJSON = `
import json
import sys
import dnf
from libdnf import transaction

with dnf.Base() as base:
    results = []
    for entry in base.history.old([int(arg) for arg in sys.argv[1:]]):
        if entry.return_code:
            continue
        results.append(dict(
            id=entry.tid, end_time=entry.end_timestamp, status="Ok", user_id=entry.loginuid,
            description=entry.cmdline or "", packages=[
                dict(action=item.action_name, nevra=f"{item.name}-{item.evr}.{item.arch}",
                     reason=transaction.TransactionItemReasonToString(item.reason))
                for item in entry.packages()
                if item.is_package() and item.state == transaction.TransactionItemState_DONE
            ],
        ))
    print(json.dumps(results))
`

func matchDnfAdvisories(transitions []PatchEvidence, updateinfo string) []PatchEvidence {
	type fix struct{ cve, version string }
	fixes := make(map[[2]string]map[fix]bool)
	for _, line := range strings.Split(updateinfo, "\n") {
		f := strings.Fields(line)
		if len(f) == 4 && f[0] == "i" {
			f = f[1:]
		}
		if len(f) != 3 || !cveIDPattern.MatchString(f[0]) {
			continue
		}
		item, ok := parseHistoryNEVRA(f[2])
		if !ok {
			continue
		}
		key := [2]string{item.name, item.arch}
		if fixes[key] == nil {
			fixes[key] = make(map[fix]bool)
		}
		fixes[key][fix{f[0], item.version}] = true
	}
	var matched []PatchEvidence
	for _, item := range transitions {
		for fix := range fixes[[2]string{item.Package, item.Arch}] {
			item.CVE, item.FixedVersion = fix.cve, fix.version
			matched = append(matched, item)
		}
	}
	return matched
}

func collectDnfPackageHistory(ctx context.Context) ([]PackageHistoryEvent, []PatchEvidence, error) {
	frontend := RPMFrontend()
	if frontend == "" {
		return nil, nil, nil
	}
	dnf5, err := IsDNF5(ctx, frontend)
	if err != nil {
		return nil, nil, err
	}
	run := func(args ...string) (string, error) {
		// The frontend comes from RPMFrontend and the only dynamic operands are positive transaction IDs.
		// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
		cmd := exec.CommandContext(ctx, frontend, append([]string{"-C", "-q", "--color=never"}, args...)...)
		cmd.Env = append(os.Environ(), "LC_ALL=C", "TZ=UTC")
		out, err := cmd.Output()
		return string(out), err
	}
	listArgs := []string{"history", "list"}
	if dnf5 {
		listArgs = append(listArgs, "--json")
	}
	list, err := run(listArgs...)
	if err != nil {
		return nil, nil, fmt.Errorf("list DNF history: %w", err)
	}
	var ids []int
	if dnf5 {
		var transactions []struct {
			ID int `json:"id"`
		}
		if err := json.Unmarshal([]byte(list), &transactions); err != nil {
			return nil, nil, fmt.Errorf("decode DNF history list: %w", err)
		}
		for _, tx := range transactions {
			if tx.ID > 0 {
				ids = append(ids, tx.ID)
			}
		}
		slices.Sort(ids)
		slices.Reverse(ids)
	} else {
		for _, line := range strings.Split(list, "\n") {
			first, _, _ := strings.Cut(line, "|")
			if id, err := strconv.Atoi(strings.TrimSpace(first)); err == nil && id > 0 {
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		return nil, nil, nil
	}
	args := []string{"history", "info"}
	if dnf5 {
		args = append(args, "--json")
	}
	var transactionIDs []string
	for _, id := range ids[:min(len(ids), 128)] {
		transactionIDs = append(transactionIDs, strconv.Itoa(id))
	}
	var events []PackageHistoryEvent
	if !dnf5 {
		for _, python := range []string{"/usr/libexec/platform-python", "/usr/bin/python3"} {
			if _, err := os.Stat(python); err != nil {
				continue
			}
			// The interpreter is one of two fixed system paths. The script is constant and positive IDs are separate arguments.
			// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command
			cmd := exec.CommandContext(ctx, python, append([]string{"-I", "-c", dnf4HistoryJSON}, transactionIDs...)...)
			if output, err := cmd.Output(); err == nil {
				if events, err = parseDnfHistoryJSON(string(output)); err == nil {
					break
				}
			}
		}
	}
	if len(events) == 0 {
		history, err := run(append(args, transactionIDs...)...)
		if err != nil {
			return nil, nil, fmt.Errorf("read DNF history: %w", err)
		}
		if dnf5 {
			events, err := parseDnfHistoryJSON(history)
			return events, nil, err
		}
		events = parseDnfHistory(history)
	}
	transitions := upgradeEvidence(events, nil)
	if len(transitions) == 0 {
		return events, nil, nil
	}
	advisories, err := run("updateinfo", "list", "--all", "--with-cve")
	if err != nil {
		return events, nil, fmt.Errorf("read RPM advisories: %w", err)
	}
	return events, matchDnfAdvisories(transitions, advisories), nil
}
