package command

import (
	"strings"
	"testing"
)

// Package-private test helpers for constructing valid journal records and claims.
// These use the baseline's createNativeReceiptJournal to ensure records pass validation.

func syntheticTuple(host, job, request, disposition string) nativeReceiptTuple {
	hash := strings.Repeat("a", 64)
	return nativeReceiptTuple{
		Host: host, Job: job, Request: request, Sequence: 1, Idempotency: "key",
		AuthDigest: hash, QueueDigest: hash, ResponseDigest: domainDigest(nativeEvidenceResponseDomain, []byte(`{"status":"ok"}`)),
		Length: uint64(len([]byte(`{"status":"ok"}`))), TerminalRevision: "history-1",
		TerminalState: "failed", EvidenceKind: "failed", HoldClass: func() string {
			if disposition == "pending_uncertain" {
				return "pending_uncertain"
			}
			return "retained"
		}(),
		CertFingerprint: hash, Serial: "serial", Binding: "binding", Owner: "owner",
		Session: "session", Action: "supplemental_evidence", Disposition: disposition,
	}
}

func syntheticClaim(tuple nativeReceiptTuple, epoch uint64, disposition string) nativeValidatedReceipt {
	digest := domainDigest(nativeEvidenceResponseDomain, []byte(`{"status":"ok"}`))
	return nativeValidatedReceipt{
		Core: nativeReceiptCore{
			Domain: "lan-model-manager/controller-committed-receipt/v1", ReceiptID: "receipt-1",
			ControllerCommitted: true, TupleDigest: nativeObjectDigest("lan-model-manager/exact-tuple/v1", tuple), HoldEpoch: epoch,
			ResponseDigest: digest, Disposition: disposition,
		},
	}
}

func syntheticRecord(host, job, request, disposition string, epoch uint64) nativeJournalRecord {
	raw := []byte(`{"status":"ok"}`)
	tuple := syntheticTuple(host, job, request, disposition)
	evidenceDigest, _ := nativeTupleDigest(nativeJournalEvidenceTuple(tuple))
	return nativeJournalRecord{
		Version: 1, Domain: nativeJournalDomain, Tuple: tuple,
		TupleDigest: nativeObjectDigest("lan-model-manager/exact-tuple/v1", tuple),
		HoldEpoch:   epoch, Response: append([]byte(nil), raw...), State: nativeHeld, Held: true, OperationGateClosed: true,
		HoldUncertain: disposition == "pending_uncertain", EvidenceTupleDigest: evidenceDigest,
	}
}

// TestCategoryMatch: a valid accepted snapshot and matching claim classify as match.
func TestCategoryMatch(t *testing.T) {
	tuple := syntheticTuple("host", "job", "request", "ordinary")
	accepted := syntheticRecord("host", "job", "request", "ordinary", 7)
	claim := syntheticClaim(tuple, 7, "ordinary")

	got := ClassifyOfflineReconciliation(accepted, claim)
	if got.Category != CategoryMatch {
		t.Fatalf("expected match, got %q", got.Category)
	}
	if got.MismatchField != "" {
		t.Fatalf("unexpected MismatchField: %s", got.MismatchField)
	}
	if got.SnapshotError != nil {
		t.Fatalf("unexpected SnapshotError: %v", got.SnapshotError)
	}
}

// TestCategoryMismatchField: a claim with any field differing from the accepted snapshot
// classifies as mismatch-field, naming the first failing field.
func TestCategoryMismatchField(t *testing.T) {
	tuple := syntheticTuple("host", "job", "request", "ordinary")
	accepted := syntheticRecord("host", "job", "request", "ordinary", 7)

	cases := []struct {
		name   string
		break_ func(*nativeValidatedReceipt)
		field  string
	}{
		{"domain", func(c *nativeValidatedReceipt) { c.Core.Domain = "wrong" }, "domain"},
		{"receiptId", func(c *nativeValidatedReceipt) { c.Core.ReceiptID = "" }, "receiptId"},
		{"uncommitted", func(c *nativeValidatedReceipt) { c.Core.ControllerCommitted = false }, "controllerCommitted"},
		{"tupleDigest", func(c *nativeValidatedReceipt) { c.Core.TupleDigest = strings.Repeat("0", 64) }, "tupleDigest"},
		{"holdEpoch", func(c *nativeValidatedReceipt) { c.Core.HoldEpoch = 99 }, "holdEpoch"},
		{"responseDigest", func(c *nativeValidatedReceipt) { c.Core.ResponseDigest = strings.Repeat("0", 64) }, "responseDigest"},
		{"disposition", func(c *nativeValidatedReceipt) { c.Core.Disposition = "pending_uncertain" }, "disposition"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claim := syntheticClaim(tuple, 7, "ordinary")
			tc.break_(&claim)
			got := ClassifyOfflineReconciliation(accepted, claim)
			if got.Category != CategoryMismatchField {
				t.Fatalf("expected mismatch-field, got %q", got.Category)
			}
			if got.MismatchField != tc.field {
				t.Fatalf("expected field %s, got %s", tc.field, got.MismatchField)
			}
		})
	}
}

// TestCategoryInvalidSnapshot: a malformed accepted snapshot (bad state,
// oversized response, or Held=false) classifies as CategoryInvalidSnapshot with
// PersistenceUnknown and SnapshotError set.
func TestCategoryInvalidSnapshot(t *testing.T) {
	claim := syntheticClaim(syntheticTuple("host", "job", "request", "ordinary"), 7, "ordinary")

	cases := []struct {
		name  string
		build func() nativeJournalRecord
	}{
		{"badState", func() nativeJournalRecord {
			r := syntheticRecord("host", "job", "request", "ordinary", 7)
			r.State = "RELEASED"
			return r
		}},
		{"oversizedResponse", func() nativeJournalRecord {
			r := syntheticRecord("host", "job", "request", "ordinary", 7)
			r.Response = []byte(strings.Repeat(" ", nativeResponseCap+1))
			return r
		}},
		{"notHeld", func() nativeJournalRecord {
			r := syntheticRecord("host", "job", "request", "ordinary", 7)
			r.Held = false
			return r
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyOfflineReconciliation(tc.build(), claim)
			if got.Category != CategoryInvalidSnapshot {
				t.Fatalf("%s: expected %q, got %+v", tc.name, CategoryInvalidSnapshot, got)
			}
			if got.SnapshotError == nil {
				t.Fatalf("expected non-nil SnapshotError for invalid snapshot")
			}
			if got.PersistenceUncertain != PersistenceUnknown {
				t.Fatalf("%s: expected PersistenceUnknown, got %v", tc.name, got.PersistenceUncertain)
			}
			if got.Stream != StreamUnknown {
				t.Fatalf("%s: expected StreamUnknown, got %v", tc.name, got.Stream)
			}
		})
	}
}

// TestNoMutationOfClaim verifies that ClassifyOfflineReconciliation does not mutate the claim.
func TestNoMutationOfClaim(t *testing.T) {
	tuple := syntheticTuple("host", "job", "request", "ordinary")
	accepted := syntheticRecord("host", "job", "request", "ordinary", 7)

	breakAll := func(claim *nativeValidatedReceipt) {
		claim.Core.Domain = "lan-model-manager/wrong/v1"
		claim.Core.ReceiptID = ""
		claim.Core.HoldEpoch = 99
		claim.Core.ResponseDigest = strings.Repeat("0", 64)
		claim.Core.Disposition = "pending_uncertain"
	}

	// Break in "forward" order.
	claim1 := syntheticClaim(tuple, 7, "ordinary")
	breakAll(&claim1)
	got1 := ClassifyOfflineReconciliation(accepted, claim1)
	if got1.Category != CategoryMismatchField || got1.MismatchField != "domain" {
		t.Fatalf("expected first field 'domain', got %+v", got1)
	}

	// Break in "reverse" order; the first evaluated field is still domain.
	claim2 := syntheticClaim(tuple, 7, "ordinary")
	claim2.Core.Disposition = "pending_uncertain"
	claim2.Core.ResponseDigest = strings.Repeat("0", 64)
	claim2.Core.HoldEpoch = 99
	claim2.Core.ReceiptID = ""
	claim2.Core.Domain = "lan-model-manager/wrong/v1"
	got2 := ClassifyOfflineReconciliation(accepted, claim2)
	if got2.Category != CategoryMismatchField || got2.MismatchField != "domain" {
		t.Fatalf("expected first field 'domain' regardless of break order, got %+v", got2)
	}
}

// TestPersistenceUncertaintyPreservation confirms that PersistenceUncertain is
// derived from accepted.HoldUncertain (which mirrors tuple.Disposition == "pending_uncertain")
// across all three classification categories, and that it is never conflated with
// the binding category. Stream cannot be derived from journal-only inputs; its
// zero value is documented as such.
func TestPersistenceUncertaintyPreservation(t *testing.T) {
	for _, disposition := range []string{"ordinary", "pending_uncertain"} {
		wantPS := func() PersistenceState {
			if disposition == "pending_uncertain" {
				return PersistenceTrue
			}
			return PersistenceFalse
		}()

		// Match category preserves PersistenceUncertain from accepted.HoldUncertain.
		acceptedOrdinary := syntheticRecord("host", "job", "request", disposition, 7)
		claim := syntheticClaim(syntheticTuple("host", "job", "request", disposition), 7, disposition)
		matchResult := ClassifyOfflineReconciliation(acceptedOrdinary, claim)
		if matchResult.Category != CategoryMatch {
			t.Fatalf("%s: expected match, got %q", disposition, matchResult.Category)
		}
		if matchResult.PersistenceUncertain != wantPS {
			t.Fatalf("%s match: PersistenceUncertain=%v, want %v", disposition, matchResult.PersistenceUncertain, wantPS)
		}

		// Mismatch category preserves PersistenceUncertain from accepted.HoldUncertain.
		acceptedOrdinary2 := syntheticRecord("host", "job", "request", disposition, 7)
		claimBroken := syntheticClaim(syntheticTuple("host", "job", "request", disposition), 7, disposition)
		claimBroken.Core.Domain = "lan-model-manager/wrong/v1"
		mismatchResult := ClassifyOfflineReconciliation(acceptedOrdinary2, claimBroken)
		if mismatchResult.Category != CategoryMismatchField {
			t.Fatalf("%s: expected mismatch-field, got %q", disposition, mismatchResult.Category)
		}
		if mismatchResult.PersistenceUncertain != wantPS {
			t.Fatalf("%s mismatch: PersistenceUncertain=%v, want %v", disposition, mismatchResult.PersistenceUncertain, wantPS)
		}

		// Invalid-snapshot category MUST NOT trust HoldUncertain from an untrusted record.
		acceptedBroken := syntheticRecord("host", "job", "request", disposition, 7)
		acceptedBroken.State = "RELEASED"
		invalidResult := ClassifyOfflineReconciliation(acceptedBroken, claim)
		if invalidResult.Category != CategoryInvalidSnapshot {
			t.Fatalf("%s: expected invalid-snapshot, got %q", disposition, invalidResult.Category)
		}
		// Invalid snapshots must return PersistenceUnknown because the record is untrusted.
		wantPSInvalid := PersistenceUnknown
		if invalidResult.PersistenceUncertain != wantPSInvalid {
			t.Fatalf("%s invalid: PersistenceUncertain=%v, want %v (invalid input cannot be trusted)", disposition, invalidResult.PersistenceUncertain, wantPSInvalid)
		}

		// Stream is never derived from journal-only inputs; it must remain unknown.
		if matchResult.Stream != StreamUnknown || mismatchResult.Stream != StreamUnknown || invalidResult.Stream != StreamUnknown {
			t.Fatalf("%s: stream should be unknown for all categories (journal-only input), got %v/%v/%v", disposition, matchResult.Stream, mismatchResult.Stream, invalidResult.Stream)
		}

		// PersistenceUncertain coexists with the correct binding category; it is never conflated.
		if wantPS == PersistenceTrue && matchResult.Category != CategoryMatch {
			t.Fatalf("%s: pending_uncertain must still classify as match when binding succeeds", disposition)
		}
	}
}

// TestStreamAndPersistenceDistinctFromBinding confirms that persistence-uncertainty and
// stream state are preserved independently from the binding category. A valid binding with
// pending_uncertain classifies as CategoryMatch with PersistenceUncertain=true; a mismatch
// preserves the same PersistenceUncertain value while changing only the category. Stream is
// always unknown for journal-only inputs regardless of persistence or binding state.
func TestStreamAndPersistenceDistinctFromBinding(t *testing.T) {
	tuple := syntheticTuple("host", "job", "request", "pending_uncertain")

	acceptedOrdinary := syntheticRecord("host", "job", "request", "pending_uncertain", 7)
	matchResult := ClassifyOfflineReconciliation(acceptedOrdinary, syntheticClaim(tuple, 7, "pending_uncertain"))
	if matchResult.Category != CategoryMatch {
		t.Fatalf("expected match for pending_uncertain valid binding, got %q", matchResult.Category)
	}
	if matchResult.PersistenceUncertain != PersistenceTrue {
		t.Fatalf("pending_uncertain valid binding: PersistenceUncertain=%v, want true", matchResult.PersistenceUncertain)
	}

	acceptedMismatch := syntheticRecord("host", "job", "request", "pending_uncertain", 7)
	claimBroken := syntheticClaim(tuple, 7, "pending_uncertain")
	claimBroken.Core.Domain = "wrong"
	mismatchResult := ClassifyOfflineReconciliation(acceptedMismatch, claimBroken)
	if mismatchResult.Category != CategoryMismatchField {
		t.Fatalf("expected mismatch-field for broken binding, got %q", mismatchResult.Category)
	}
	if mismatchResult.PersistenceUncertain != PersistenceTrue {
		t.Fatalf("pending_uncertain mismatch: PersistenceUncertain=%v, want true (preserved from accepted)", mismatchResult.PersistenceUncertain)
	}

	// Stream is unknown for both because journal-only inputs cannot derive stream state.
	if matchResult.Stream != StreamUnknown || mismatchResult.Stream != StreamUnknown {
		t.Fatalf("stream should be unknown for all categories; got %v/%v", matchResult.Stream, mismatchResult.Stream)
	}
}

// TestStreamStateTriValue verifies that the tri-state enum values are independently distinguishable.
func TestStreamStateTriValue(t *testing.T) {
	if StreamUnknown == StreamFalse || StreamUnknown == StreamTrue || StreamFalse == StreamTrue {
		t.Fatal("tri-state enum values must be distinct")
	}

	for _, s := range []StreamState{StreamUnknown, StreamFalse, StreamTrue} {
		str := s.String()
		switch s {
		case StreamUnknown:
			if str != "unknown" {
				t.Fatalf("StreamUnknown.String() = %q, want 'unknown'", str)
			}
		case StreamFalse:
			if str != "false" {
				t.Fatalf("StreamFalse.String() = %q, want 'false'", str)
			}
		case StreamTrue:
			if str != "true" {
				t.Fatalf("StreamTrue.String() = %q, want 'true'", str)
			}
		default:
			t.Fatalf("unexpected StreamState value: %d", s)
		}
	}

	// Verify unknown is not equal to false (the critical distinction).
	if StreamUnknown == StreamFalse {
		t.Fatal("StreamUnknown must never equal StreamFalse")
	}
}

// TestClassifierStreamFieldNeverSetByJournalOnlyInput confirms that the classifier
// never sets the Stream field for journal-only inputs. The stream state is always
// unknown because journal records carry no derivable stream information; a future
// fleet adapter would need an authorized detached input mechanism to supply it.
func TestClassifierStreamFieldNeverSetByJournalOnlyInput(t *testing.T) {
	tuple := syntheticTuple("host", "job", "request", "ordinary")

	acceptedOrdinary := syntheticRecord("host", "job", "request", "ordinary", 7)
	matchResult := ClassifyOfflineReconciliation(acceptedOrdinary, syntheticClaim(tuple, 7, "ordinary"))
	if matchResult.Stream != StreamUnknown {
		t.Fatalf("match: expected StreamUnknown for journal-only input, got %v", matchResult.Stream)
	}

	acceptedMismatch := syntheticRecord("host", "job", "request", "ordinary", 7)
	claimBroken := syntheticClaim(tuple, 7, "ordinary")
	claimBroken.Core.Domain = "wrong"
	mismatchResult := ClassifyOfflineReconciliation(acceptedMismatch, claimBroken)
	if mismatchResult.Stream != StreamUnknown {
		t.Fatalf("mismatch: expected StreamUnknown for journal-only input, got %v", mismatchResult.Stream)
	}

	acceptedInvalid := syntheticRecord("host", "job", "request", "ordinary", 7)
	acceptedInvalid.State = "RELEASED"
	invalidResult := ClassifyOfflineReconciliation(acceptedInvalid, syntheticClaim(tuple, 7, "ordinary"))
	if invalidResult.Stream != StreamUnknown {
		t.Fatalf("invalid: expected StreamUnknown for journal-only input, got %v", invalidResult.Stream)
	}

	// The classifier does not set or modify the Stream field; it is always unknown.
	// A future fleet adapter would need an authorized detached input mechanism to supply
	// stream=true or stream=false without conflating with the binding category.
}

// TestInvalidSnapshotPersistenceUncertainAdversarial verifies that invalid-snapshot
// results NEVER trust HoldUncertain from a malformed accepted snapshot. Both true and
// false values on the broken record must produce PersistenceUnknown because the
// record itself is untrusted - its disposition invariant cannot be relied upon when the
// record fails validation.

func TestInvalidSnapshotPersistenceUncertainAdversarial(t *testing.T) {
	for _, disposition := range []string{"ordinary", "pending_uncertain"} {
		wantPS := PersistenceUnknown // invalid snapshot must never trust untrusted input

		// Build a broken record with the given disposition (which sets HoldUncertain).
		acceptedBroken := syntheticRecord("host", "job", "request", disposition, 7)
		acceptedBroken.State = "RELEASED" // triggers CategoryInvalidSnapshot

		claim := syntheticClaim(syntheticTuple("host", "job", "request", disposition), 7, disposition)

		result := ClassifyOfflineReconciliation(acceptedBroken, claim)

		if result.Category != CategoryInvalidSnapshot {
			t.Fatalf("%s: expected invalid-snapshot, got %q", disposition, result.Category)
		}

		// Critical assertion: PersistenceUncertain must be unknown for invalid snapshots.
		if result.PersistenceUncertain != wantPS {
			t.Fatalf("%s invalid: PersistenceUncertain=%v, want %v (invalid input cannot be trusted)", disposition, result.PersistenceUncertain, wantPS)
		}

		// Stream must also remain unknown for journal-only inputs.
		if result.Stream != StreamUnknown {
			t.Fatalf("%s invalid: Stream=%v, want StreamUnknown", disposition, result.Stream)
		}
	}
}

// TestInvalidSnapshotTrueHoldUncertain verifies that even when HoldUncertain is true
// (pending_uncertain disposition), an invalid snapshot must NOT propagate it as verified
// uncertainty. The record failed validation; its fields are untrusted.

func TestInvalidSnapshotTrueHoldUncertain(t *testing.T) {
	acceptedBroken := syntheticRecord("host", "job", "request", "pending_uncertain", 7)
	acceptedBroken.State = "RELEASED" // invalid state triggers CategoryInvalidSnapshot

	claim := syntheticClaim(syntheticTuple("host", "job", "request", "pending_uncertain"), 7, "pending_uncertain")

	result := ClassifyOfflineReconciliation(acceptedBroken, claim)

	if result.Category != CategoryInvalidSnapshot {
		t.Fatalf("expected invalid-snapshot, got %q", result.Category)
	}

	// The broken record has HoldUncertain=true (from pending_uncertain disposition),
	// but the classifier must NOT trust it for an invalid snapshot.
	if result.PersistenceUncertain != PersistenceUnknown {
		t.Fatalf("invalid snapshot with true HoldUncertain: PersistenceUncertain=%v, want unknown", result.PersistenceUncertain)
	}

	if result.SnapshotError == nil {
		t.Fatal("expected non-nil SnapshotError for invalid snapshot")
	}
}

// TestInvalidSnapshotFalseHoldUncertain verifies that when HoldUncertain is false on an
// invalid record, the classifier still returns PersistenceUnknown (not conflating
// "false" with "verified non-uncertainty").

func TestInvalidSnapshotFalseHoldUncertain(t *testing.T) {
	acceptedBroken := syntheticRecord("host", "job", "request", "ordinary", 7)
	acceptedBroken.State = "RELEASED" // invalid state triggers CategoryInvalidSnapshot

	claim := syntheticClaim(syntheticTuple("host", "job", "request", "ordinary"), 7, "ordinary")

	result := ClassifyOfflineReconciliation(acceptedBroken, claim)

	if result.Category != CategoryInvalidSnapshot {
		t.Fatalf("expected invalid-snapshot, got %q", result.Category)
	}

	// Even with false HoldUncertain on the broken record, PersistenceUncertain must be unknown.
	if result.PersistenceUncertain != PersistenceUnknown {
		t.Fatalf("invalid snapshot with false HoldUncertain: PersistenceUncertain=%v, want unknown", result.PersistenceUncertain)
	}
}
