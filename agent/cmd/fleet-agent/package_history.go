package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"log"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/yourorg/fleet-agent/internal"
)

type patchHistoryPayload struct {
	AgentID string                   `json:"agent_id"`
	Manager string                   `json:"manager"`
	Entries []internal.PatchEvidence `json:"entries"`
}

type packageHistoryPayload struct {
	AgentID string                         `json:"agent_id"`
	Manager string                         `json:"manager"`
	Entries []internal.PackageHistoryEvent `json:"entries"`
}

type patchHistoryPublisher struct {
	mu            sync.Mutex
	sentAt        time.Time
	digest        [sha256.Size]byte
	packageDigest [sha256.Size]byte
}

func (p *patchHistoryPublisher) publish(client *http.Client, serverURL, agentID, manager, token string) {
	if !p.mu.TryLock() {
		return
	}
	defer p.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	events, entries, err := internal.CollectPackageHistory(ctx, manager)
	p.publishPackages(client, serverURL, agentID, manager, token, events)
	if err != nil {
		log.Printf("package history: %v", err)
		return
	}
	slices.SortStableFunc(entries, func(a, b internal.PatchEvidence) int {
		if order := cmp.Compare(b.InstalledUnix, a.InstalledUnix); order != 0 {
			return order
		}
		for _, order := range []int{
			cmp.Compare(a.Package, b.Package), cmp.Compare(a.Arch, b.Arch),
			cmp.Compare(a.Before, b.Before), cmp.Compare(a.After, b.After),
			cmp.Compare(a.CVE, b.CVE), cmp.Compare(a.FixedVersion, b.FixedVersion),
			cmp.Compare(a.Source, b.Source), cmp.Compare(a.SourcePackage, b.SourcePackage),
		} {
			if order != 0 {
				return order
			}
		}
		return 0
	})
	body, _ := json.Marshal(entries)
	digest := sha256.Sum256(body)
	// Replay occasionally so CVE metadata synchronized after the first upload is
	// applied even if the local logs have not changed.
	if digest == p.digest && time.Since(p.sentAt) < time.Hour {
		return
	}
	const batchSize = 500
	for start := 0; start < len(entries); {
		end := min(start+batchSize, len(entries))
		if manager == "rpm" && end < len(entries) {
			// Keep the different advisory versions for a package transition
			// together so the server can choose its applicable fixed version.
			split := end
			for split > start && samePatchTransition(entries[split-1], entries[end]) {
				split--
			}
			if split > start {
				end = split
			}
		}
		batch := patchHistoryPayload{agentID, manager, entries[start:end]}
		if _, status := postJSON(client, serverURL+"/agent/inventory/patch-history", batch, token); status != http.StatusOK {
			return
		}
		start = end
	}
	p.digest, p.sentAt = digest, time.Now()
}

func (p *patchHistoryPublisher) publishPackages(
	client *http.Client, serverURL, agentID, manager, token string, events []internal.PackageHistoryEvent,
) {
	slices.SortFunc(events, func(a, b internal.PackageHistoryEvent) int {
		return cmp.Or(
			cmp.Compare(b.OccurredUnix, a.OccurredUnix),
			cmp.Compare(a.TransactionID, b.TransactionID),
			cmp.Compare(a.Package, b.Package),
			cmp.Compare(a.Arch, b.Arch),
			cmp.Compare(a.Before, b.Before),
			cmp.Compare(a.After, b.After),
			cmp.Compare(a.Action, b.Action),
			cmp.Compare(a.Source, b.Source),
			cmp.Compare(a.TransactionRef, b.TransactionRef),
			cmp.Compare(a.Initiator, b.Initiator),
		)
	})
	body, _ := json.Marshal(events)
	digest := sha256.Sum256(body)
	if digest == p.packageDigest {
		return
	}
	const batchSize = 500
	for start := 0; start < len(events); start += batchSize {
		batch := packageHistoryPayload{agentID, manager, events[start:min(start+batchSize, len(events))]}
		if _, status := postJSON(client, serverURL+"/agent/inventory/package-history", batch, token); status != http.StatusOK {
			return
		}
	}
	p.packageDigest = digest
}

func samePatchTransition(a, b internal.PatchEvidence) bool {
	return a.InstalledUnix == b.InstalledUnix && a.Package == b.Package && a.Arch == b.Arch &&
		a.Before == b.Before && a.After == b.After && a.CVE == b.CVE
}
