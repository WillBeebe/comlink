package forum_test

import (
	"fmt"
	"time"

	"github.com/WillBeebe/comlink/forum"
)

// ExampleDirectory_Search demonstrates verifying a signed sample service
// directory against a separate operator-pinned TrustConfig and ranking
// matching peers deterministically without authorizing execution.
func ExampleDirectory_Search() {
	refTime := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	dataset, err := forum.BuildSampleDataset(refTime, true)
	if err != nil {
		panic(err)
	}
	trustStore, err := forum.NewTrustStore(dataset.Trust)
	if err != nil {
		panic(err)
	}
	dir, err := forum.NewDirectory(trustStore)
	if err != nil {
		panic(err)
	}

	ingest := dir.IngestBatch(dataset.Directory.Listings, refTime)
	maxBudget := uint64(50)
	res, err := dir.Search(forum.Query{
		Capabilities:    []string{"code.review"},
		MaxBudget:       &maxBudget,
		CostUnit:        "credits",
		MinAvailability: forum.AvailabilityBusy,
	}, refTime)
	if err != nil {
		panic(err)
	}

	fmt.Printf("accepted=%d active=%d rejected=%d\n", ingest.AcceptedCount, ingest.ActivePeers, ingest.RejectedCount)
	fmt.Printf("advisory_only=%v authorization_granted=%v\n", res.AdvisoryOnly, res.AuthorizationGranted)
	for _, c := range res.Candidates {
		fmt.Printf("#%d %s avail=%s cost=%d%s slots=%d rev=%d\n",
			c.Rank, c.PeerID, c.Availability, c.CostUnits, c.CostUnit, c.AvailableSlots, c.Revision)
	}

	// Output:
	// accepted=6 active=5 rejected=0
	// advisory_only=true authorization_granted=false
	// #1 peer-delta avail=available cost=25credits slots=2 rev=3
	// #2 peer-bravo avail=available cost=40credits slots=4 rev=1
	// #3 peer-charlie avail=available cost=40credits slots=4 rev=5
	// #4 peer-alpha avail=available cost=40credits slots=4 rev=2
	// #5 peer-echo avail=busy cost=15credits slots=1 rev=1
}
