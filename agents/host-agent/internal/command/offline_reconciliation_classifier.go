package command

import "fmt"

// OfflineReconciliationCategory identifies which offline-reconciliation bucket a
// classified (accepted snapshot, claimed receipt) pair falls into.
type OfflineReconciliationCategory string

const (
	// CategoryMatch means every field the claim carries agrees with the accepted
	// snapshot (binding validates).
	CategoryMatch OfflineReconciliationCategory = "match"
	// CategoryMismatchField means the binding failed; MismatchField names the
	// first failing field.
	CategoryMismatchField OfflineReconciliationCategory = "mismatch-field"
	// CategoryInvalidSnapshot means the accepted snapshot itself was malformed;
	// SnapshotError carries the reason.
	CategoryInvalidSnapshot OfflineReconciliationCategory = "invalid-snapshot"
)

// StreamState identifies whether the held completion was admitted as a stream
// operation, not-stream, or unknown (when the accepted snapshot carries no
// derivable stream information).
type StreamState int

const (
	StreamUnknown StreamState = iota // accepted snapshot carries no derivable stream information
	StreamFalse                      // confirmed non-stream operation
	StreamTrue                       // confirmed stream operation
)

func (s StreamState) String() string {
	switch s {
	case StreamUnknown:
		return "unknown"
	case StreamFalse:
		return "false"
	case StreamTrue:
		return "true"
	default:
		return fmt.Sprintf("StreamState(%d)", int(s))
	}
}

// PersistenceState identifies whether persistence uncertainty is known to be
// true, false, or unknown (when the accepted snapshot was itself malformed).
//
// Unknown must never be conflated with false: invalid snapshots cannot derive
// persistence state and must remain unknown so that a future fleet adapter can
// supply it without ambiguity.
type PersistenceState int

const (
	PersistenceUnknown PersistenceState = iota // accepted snapshot carries no derivable persistence information
	PersistenceFalse                           // confirmed non-uncertain operation
	PersistenceTrue                            // confirmed uncertain operation
)

func (p PersistenceState) String() string {
	switch p {
	case PersistenceUnknown:
		return "unknown"
	case PersistenceFalse:
		return "false"
	case PersistenceTrue:
		return "true"
	default:
		return fmt.Sprintf("PersistenceState(%d)", int(p))
	}
}

// ReconciliationResult holds the deterministic classification outcome of
// ClassifyOfflineReconciliation. MismatchField is non-empty only when
// Category == CategoryMismatchField; SnapshotError is non-empty only when
// Category == CategoryInvalidSnapshot.
type ReconciliationResult struct {
	Category             OfflineReconciliationCategory
	MismatchField        string // non-empty only when Category == CategoryMismatchField
	SnapshotError        error  // non-empty only when Category == CategoryInvalidSnapshot
	PersistenceUncertain PersistenceState
	Stream               StreamState
}

// ClassifyOfflineReconciliation classifies the relationship between an accepted
// held-receipt snapshot and a claimed controller-committed receipt into one of:
//   - match: every field agrees (binding validates)
//   - mismatch-field: binding fails; MismatchField names the first failing field
//   - invalid-snapshot: the accepted snapshot itself is malformed
//
// No input is mutated. No state is cached between calls. Trust-free and offline.
func ClassifyOfflineReconciliation(accepted nativeJournalRecord, claim nativeValidatedReceipt) ReconciliationResult {
	err := ValidateNativeReceiptBinding(accepted, claim)
	if err == nil {
		return ReconciliationResult{
			Category:             CategoryMatch,
			PersistenceUncertain: toPersistenceState(accepted.HoldUncertain),
			Stream:               StreamUnknown,
		}
	}

	be, ok := err.(*nativeReceiptBindingError)
	if !ok {
		return ReconciliationResult{
			Category:             CategoryInvalidSnapshot,
			SnapshotError:        err,
			PersistenceUncertain: PersistenceUnknown, // invalid snapshot cannot be trusted
			Stream:               StreamUnknown,
		}
	}

	if be.Invalid() {
		return ReconciliationResult{
			Category:             CategoryInvalidSnapshot,
			SnapshotError:        err,
			PersistenceUncertain: PersistenceUnknown, // invalid snapshot cannot be trusted
			Stream:               StreamUnknown,
		}
	}

	return ReconciliationResult{
		Category:             CategoryMismatchField,
		MismatchField:        string(be.Field()),
		PersistenceUncertain: toPersistenceState(accepted.HoldUncertain),
		Stream:               StreamUnknown,
	}
}

// toPersistenceState converts a boolean HoldUncertain value to the tri-state
// PersistenceState enum. This helper exists so that valid records always produce
// an explicit true or false, never unknown.
func toPersistenceState(holdUncertain bool) PersistenceState {
	if holdUncertain {
		return PersistenceTrue
	}
	return PersistenceFalse
}
