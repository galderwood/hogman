package verify

import (
	"bytes"
	"slices"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/portshare"
)

// RevocationVerdict reports the outcome of applying one RevocationEntry.
type RevocationVerdict struct {
	Entry                penlock.RevocationEntry
	EntryHash            [penlock.HashSize]byte
	Duplicate            bool
	HasGap               bool
	EquivocationDetected bool
	PrevHashMismatch     bool
	WatermarkEligible    bool // true iff entry.IssuedAt <= now + MaxClockSkewSeconds
}

// ApplyRevocationEntry validates a raw canonical CBOR RevocationEntry against
// snap and merges it into a cloned RevocationState using CRDT union, gap
// buffering, and equivocation-fork rules.
//
// Valid entries from active non-removed authority keys with issued_at > now + 5m
// STILL apply their revocations (with WatermarkEligible == false so the caller
// does not advance ownerWatermark). Entries from removed or inactive keys are
// rejected unconditionally without deleting previously persisted revocations.
func ApplyRevocationEntry(
	snap AuthoritySnapshot,
	state RevocationState,
	rawBytes []byte,
	now int64,
) (RevocationState, RevocationVerdict, error) {
	canonical, err := snap.prepare()
	if err != nil {
		return state, RevocationVerdict{}, err
	}
	entry, err := penlock.DecodeRevocationEntry(rawBytes)
	if err != nil {
		return state, RevocationVerdict{}, err
	}
	if err := checkHeader(snap, canonical, entry.PenZone, entry.TKAStateID, entry.KeyAddedAUM); err != nil {
		return state, RevocationVerdict{}, err
	}
	signerID := toArray32(entry.SignerKeyID)
	pub, err := snap.ActiveKey(signerID)
	if err != nil {
		return state, RevocationVerdict{}, err
	}
	if !slices.Contains(snap.CanonicalChain[toArray32(entry.KeyAddedAUM)].AddedKeyIDs, signerID) {
		return state, RevocationVerdict{}, ErrKeyAddedAUMMismatch
	}
	if err := entry.VerifySignature(pub); err != nil {
		return state, RevocationVerdict{}, err
	}

	return applyVerifiedRevocationEntry(state, entry, signerID, rawBytes, now)
}

// ApplyPersistedForkOrphanedRevocationEntry replays an already-persisted local
// RevocationEntry whose original key_added_aum was pruned by a winning concurrent
// TKA fork switch (L-02). It MUST ONLY be called when replaying locally
// persisted PinState entries—NEVER for newly received network entries.
//
// It strictly fails closed unless:
//   - entry decodes canonically with matching PenZone and TKAStateID,
//   - entry.SignerKeyID is trusted in snap (the local historical replay snapshot
//     of keys introduced on the winning canonical Head -> ... -> Genesis chain),
//   - entry.SignerKeyID was legitimately introduced on snap's winning canonical
//     Head -> ... -> Genesis chain, and
//   - entry's Ed25519 signature verifies over the original canonical CBOR bytes.
//
// Fork-orphaned entries apply their revocation targets monotonically WITHOUT
// mutating state.Signers[signerID] (MaxSeq / LastHash / Buffered / HasGap /
// EquivocationDetected), leaving the signer's winning-fork revlog cursor clean.
func ApplyPersistedForkOrphanedRevocationEntry(
	snap AuthoritySnapshot,
	state RevocationState,
	rawBytes []byte,
	now int64,
) (RevocationState, RevocationVerdict, error) {
	canonical, err := snap.prepare()
	if err != nil {
		return state, RevocationVerdict{}, err
	}
	entry, err := penlock.DecodeRevocationEntry(rawBytes)
	if err != nil {
		return state, RevocationVerdict{}, err
	}
	if entry.PenZone != snap.PenZone {
		return state, RevocationVerdict{}, ErrPenMismatch
	}
	if !bytes.Equal(entry.TKAStateID, snap.TKAStateID[:]) {
		return state, RevocationVerdict{}, ErrStateIDMismatch
	}
	signerID := toArray32(entry.SignerKeyID)
	pub, err := snap.ActiveKey(signerID)
	if err != nil {
		return state, RevocationVerdict{}, err
	}
	introducedOnWinningFork := false
	for h := range canonical {
		if slices.Contains(snap.CanonicalChain[h].AddedKeyIDs, signerID) {
			introducedOnWinningFork = true
			break
		}
	}
	if !introducedOnWinningFork {
		return state, RevocationVerdict{}, ErrKeyAddedAUMMismatch
	}
	if err := entry.VerifySignature(pub); err != nil {
		return state, RevocationVerdict{}, err
	}

	entryHash := penlock.HashCanonicalEntry(rawBytes)
	watermarkEligible := now > 0 && entry.IssuedAt-now <= penlock.MaxClockSkewSeconds
	next := state.Clone()
	applyTargets(&next, entry.Revocations)
	return next, RevocationVerdict{
		Entry:             entry,
		EntryHash:         entryHash,
		WatermarkEligible: watermarkEligible,
	}, nil
}

func applyVerifiedRevocationEntry(
	state RevocationState,
	entry penlock.RevocationEntry,
	signerID [penlock.PubKeySize]byte,
	rawBytes []byte,
	now int64,
) (RevocationState, RevocationVerdict, error) {

	entryHash := penlock.HashCanonicalEntry(rawBytes)
	prevHash := toArray32(entry.PrevHash)
	watermarkEligible := now > 0 && entry.IssuedAt-now <= penlock.MaxClockSkewSeconds

	next := state.Clone()
	st := next.Signers[signerID]
	if st == nil {
		st = &SignerRevLogState{
			AcceptedBySeq: make(map[uint64][][penlock.HashSize]byte),
			Buffered:      make(map[uint64][]BufferedRevEntry),
		}
		next.Signers[signerID] = st
	}

	// Idempotent duplicate check (exact same canonical entry hash at same seq).
	if slices.Contains(st.AcceptedBySeq[entry.Seq], entryHash) {
		return next, RevocationVerdict{
			Entry:                entry,
			EntryHash:            entryHash,
			Duplicate:            true,
			HasGap:               st.HasGap,
			EquivocationDetected: st.EquivocationDetected,
			WatermarkEligible:    watermarkEligible,
		}, nil
	}

	// Same-seq equivocation check: another distinct valid entry already exists at entry.Seq.
	if len(st.AcceptedBySeq[entry.Seq]) > 0 {
		st.EquivocationDetected = true
	}
	st.AcceptedBySeq[entry.Seq] = append(st.AcceptedBySeq[entry.Seq], entryHash)

	// Immediately apply & persist all revocations into the monotonic local union
	// regardless of seq gaps or equivocation forks.
	applyTargets(&next, entry.Revocations)

	prevHashMismatch := false
	switch {
	case entry.Seq == st.MaxSeq+1:
		if linksToPredecessor(st, entry.Seq, prevHash) {
			st.MaxSeq = entry.Seq
			st.LastHash = entryHash
		} else {
			// Valid active signer produced seq == MaxSeq+1 linking to an unseen
			// predecessor hash (withheld equivocation branch or broken chain).
			prevHashMismatch = true
			st.EquivocationDetected = true
			addBuffered(st, BufferedRevEntry{Seq: entry.Seq, Hash: entryHash, PrevHash: prevHash})
		}

	case entry.Seq > st.MaxSeq+1:
		addBuffered(st, BufferedRevEntry{Seq: entry.Seq, Hash: entryHash, PrevHash: prevHash})

	default:
		// entry.Seq <= st.MaxSeq: distinct valid hash at an already-covered seq
		// (equivocation branch). If its predecessor was missing, keep it buffered
		// only if needed; otherwise its union is already recorded in AcceptedBySeq.
		if !linksToPredecessor(st, entry.Seq, prevHash) {
			prevHashMismatch = true
			addBuffered(st, BufferedRevEntry{Seq: entry.Seq, Hash: entryHash, PrevHash: prevHash})
		}
	}

	healBuffered(st)
	st.HasGap = len(st.Buffered) > 0

	return next, RevocationVerdict{
		Entry:                entry,
		EntryHash:            entryHash,
		Duplicate:            false,
		HasGap:               st.HasGap,
		EquivocationDetected: st.EquivocationDetected,
		PrevHashMismatch:     prevHashMismatch,
		WatermarkEligible:    watermarkEligible,
	}, nil
}

func linksToPredecessor(st *SignerRevLogState, seq uint64, prevHash [penlock.HashSize]byte) bool {
	if seq == 1 {
		return prevHash == ([penlock.HashSize]byte{})
	}
	if !slices.Contains(st.AcceptedBySeq[seq-1], prevHash) {
		return false
	}
	// Never treat an unlinked buffered entry at seq-1 as a contiguous predecessor,
	// so MaxSeq/LastHash cannot advance onto an orphan equivocation branch.
	for _, b := range st.Buffered[seq-1] {
		if b.Hash == prevHash {
			return false
		}
	}
	return true
}

func addBuffered(st *SignerRevLogState, item BufferedRevEntry) {
	for _, existing := range st.Buffered[item.Seq] {
		if existing.Hash == item.Hash {
			return
		}
	}
	st.Buffered[item.Seq] = append(st.Buffered[item.Seq], item)
}

// healBuffered advances MaxSeq across any buffered entries whose PrevHash now
// links to an accepted entry at seq-1, repeating to a fixpoint.
func healBuffered(st *SignerRevLogState) {
	for {
		progressed := false
		// Check buffered entries at seq <= MaxSeq+1 in ascending order.
		seqs := make([]uint64, 0, len(st.Buffered))
		for seq := range st.Buffered {
			if seq <= st.MaxSeq+1 {
				seqs = append(seqs, seq)
			}
		}
		slices.Sort(seqs)

		for _, seq := range seqs {
			entries := st.Buffered[seq]
			remaining := entries[:0]
			var linkedHash [penlock.HashSize]byte
			linked := false
			for _, b := range entries {
				if linksToPredecessor(st, b.Seq, b.PrevHash) {
					if !linked {
						linkedHash = b.Hash
						linked = true
					}
					progressed = true
					continue
				}
				remaining = append(remaining, b)
			}
			if len(remaining) == 0 {
				delete(st.Buffered, seq)
			} else {
				st.Buffered[seq] = remaining
			}
			if linked && seq == st.MaxSeq+1 {
				st.MaxSeq = seq
				st.LastHash = linkedHash
			}
		}
		if !progressed {
			break
		}
	}
}

func applyTargets(state *RevocationState, targets []penlock.RevocationTarget) {
	for _, tgt := range targets {
		switch tgt.TargetType {
		case penlock.RevTargetMember:
			cur := state.RevokedMembers[tgt.MemberID]
			if tgt.MinRoleEpoch == 0 {
				cur.Permanent = true
			} else if tgt.MinRoleEpoch > cur.MinRoleEpoch {
				cur.MinRoleEpoch = tgt.MinRoleEpoch
			}
			state.RevokedMembers[tgt.MemberID] = cur

		case penlock.RevTargetMemberPubKey:
			state.RevokedMemberPubKeys[toArray32(tgt.PubKey)] = true

		case penlock.RevTargetNodePubKey:
			state.RevokedNodePubKeys[toArray32(tgt.PubKey)] = true

		case penlock.RevTargetSite:
			cur := state.RevokedSites[tgt.FQDN]
			if tgt.MinSiteSeq == 0 {
				cur.RevokeAll = true
			} else if tgt.MinSiteSeq > cur.MinSiteSeq {
				cur.MinSiteSeq = tgt.MinSiteSeq
			}
			state.RevokedSites[tgt.FQDN] = cur

		case penlock.RevTargetPortShare:
			if state.RevokedPortShares == nil {
				state.RevokedPortShares = make(map[string]PortShareRevocationState)
			}
			key := portshare.CanonicalKey(tgt.SubPenSlug, tgt.ShareName)
			cur := state.RevokedPortShares[key]
			if tgt.MinShareSeq == 0 {
				cur.RevokeAll = true
			} else if tgt.MinShareSeq > cur.MinShareSeq {
				cur.MinShareSeq = tgt.MinShareSeq
			}
			state.RevokedPortShares[key] = cur

		case penlock.RevTargetSubPen:
			if state.RevokedSubPens == nil {
				state.RevokedSubPens = make(map[string]SubPenRevocationState)
			}
			cur := state.RevokedSubPens[tgt.SubPenSlug]
			if tgt.MinPolicySeq == 0 {
				cur.RevokeAll = true
				cur.PolicyHashConflict = false
				cur.MinPolicySeq = 0
				cur.MinPolicyHash = [penlock.HashSize]byte{}
				cur.HasPolicyHash = false
				cur.HashesBySeq = nil
				cur.MaxAckSeq = nil
			} else if !cur.RevokeAll {
				if len(tgt.MinPolicyHash) == penlock.HashSize {
					h := toArray32(tgt.MinPolicyHash)
					if cur.HashesBySeq == nil {
						cur.HashesBySeq = make(map[uint64]map[[penlock.HashSize]byte]struct{})
					}
					if cur.HashesBySeq[tgt.MinPolicySeq] == nil {
						cur.HashesBySeq[tgt.MinPolicySeq] = make(map[[penlock.HashSize]byte]struct{})
					}
					cur.HashesBySeq[tgt.MinPolicySeq][h] = struct{}{}
					if tgt.MinPolicySeq > cur.MinPolicySeq {
						cur.MinPolicySeq = tgt.MinPolicySeq
						cur.MinPolicyHash = h
						cur.HasPolicyHash = true
					} else if tgt.MinPolicySeq == cur.MinPolicySeq && cur.HasPolicyHash && cur.MinPolicyHash != h {
						cur.HasPolicyHash = false
						cur.MinPolicyHash = [penlock.HashSize]byte{}
					}
				}
				if len(tgt.ResolvedPolicyHashes) > 0 {
					if cur.MaxAckSeq == nil {
						cur.MaxAckSeq = make(map[[penlock.HashSize]byte]uint64)
					}
					for _, rawRH := range tgt.ResolvedPolicyHashes {
						if len(rawRH) != penlock.HashSize {
							continue
						}
						rh := toArray32(rawRH)
						if tgt.MinPolicySeq > cur.MaxAckSeq[rh] {
							cur.MaxAckSeq[rh] = tgt.MinPolicySeq
						}
					}
				}
				conflict := false
				for seq, hashes := range cur.HashesBySeq {
					if len(hashes) < 2 {
						continue
					}
					for h := range hashes {
						if cur.MaxAckSeq[h] <= seq {
							conflict = true
							break
						}
					}
					if conflict {
						break
					}
				}
				cur.PolicyHashConflict = conflict
			}
			state.RevokedSubPens[tgt.SubPenSlug] = cur
		}
	}
}
