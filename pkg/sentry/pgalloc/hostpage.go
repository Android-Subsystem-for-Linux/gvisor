// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package pgalloc

import (
	"fmt"

	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

// effectiveAlign returns the power-of-two alignment required by alloc (0 if
// standard guest PageSize alignment suffices) and its target phase.
func (a *allocState) effectiveAlign() (align, phase uint64) {
	if a.huge {
		return uint64(hostarch.HugePageSize), 0
	}
	if a.align > uint64(hostarch.PageSize) {
		return a.align, a.phase
	}
	return 0, 0
}

// alignedRangeInGap selects a subrange of [gapStart, gapEnd) of length
// alloc.length satisfying (Start & (align - 1)) == phase according to
// alloc.opts.Dir.
func alignedRangeInGap(gapStart, gapEnd uint64, alloc *allocState) (memmap.FileRange, bool) {
	align, phase := alloc.effectiveAlign()
	if align == 0 {
		if gapEnd < gapStart || gapEnd-gapStart < alloc.length {
			return memmap.FileRange{}, false
		}
		if alloc.opts.Dir == BottomUp {
			return memmap.FileRange{Start: gapStart, End: gapStart + alloc.length}, true
		}
		return memmap.FileRange{Start: gapEnd - alloc.length, End: gapEnd}, true
	}

	mask := align - 1
	if alloc.opts.Dir == BottomUp {
		delta := (phase - gapStart) & mask
		start := gapStart + delta
		if start < gapStart {
			return memmap.FileRange{}, false
		}
		end := start + alloc.length
		if end < start || end > gapEnd {
			return memmap.FileRange{}, false
		}
		return memmap.FileRange{Start: start, End: end}, true
	}

	if gapEnd < alloc.length {
		return memmap.FileRange{}, false
	}
	maxStart := gapEnd - alloc.length
	delta := (maxStart - phase) & mask
	if maxStart < delta {
		return memmap.FileRange{}, false
	}
	start := maxStart - delta
	if start < gapStart {
		return memmap.FileRange{}, false
	}
	return memmap.FileRange{Start: start, End: start + alloc.length}, true
}

// findFreeGap returns a gap in unfree large enough to fit an aligned range for
// alloc, together with the chosen FileRange.
func findFreeGap(unfree *unfreeSet, alloc *allocState) (unfreeGapIterator, memmap.FileRange) {
	pick := func(minSize uint64) unfreeGapIterator {
		if alloc.opts.Dir == BottomUp {
			return unfree.FirstLargeEnoughGap(minSize)
		}
		return unfree.LastLargeEnoughGap(minSize)
	}
	ufgap := pick(alloc.length)
	if !ufgap.Ok() {
		return ufgap, memmap.FileRange{}
	}
	fr, ok := alignedRangeInGap(ufgap.Start(), ufgap.End(), alloc)
	if ok {
		return ufgap, fr
	}
	align, _ := alloc.effectiveAlign()
	if align == 0 {
		return unfreeGapIterator{}, memmap.FileRange{}
	}
	minSize := alloc.length + align - uint64(hostarch.PageSize)
	if minSize < alloc.length {
		return unfreeGapIterator{}, memmap.FileRange{}
	}
	ufgap = pick(minSize)
	if !ufgap.Ok() {
		return ufgap, memmap.FileRange{}
	}
	fr, ok = alignedRangeInGap(ufgap.Start(), ufgap.End(), alloc)
	if !ok {
		return unfreeGapIterator{}, memmap.FileRange{}
	}
	return ufgap, fr
}

// hostPageSubMask returns the bitmask of guest pages in [start, end) relative
// to the containing host-page base hostStart.
func hostPageSubMask(hostStart, start, end uint64) uint16 {
	lo := (start - hostStart) >> hostarch.PageShift
	hi := (end - hostStart) >> hostarch.PageShift
	return uint16((uint32(1) << hi) - (uint32(1) << lo))
}

// canReleaseHostPageLocked reports whether every guest page inside
// [hostStart, hostStart+HostPageSize) is accounted for by releasingMask,
// f.subreleased16k[hostStart], or a free gap in f.unfreeSmall (i.e. contains
// no live refs > 0 and no pending waste pages).
//
// Preconditions: f.mu must be locked; hostStart is HostPageSize-aligned.
func (f *MemoryFile) canReleaseHostPageLocked(hostStart uint64, releasingMask uint16) bool {
	hostFR := memmap.FileRange{Start: hostStart, End: hostStart + uint64(hostarch.HostPageSize)}
	allowed := releasingMask | f.subreleased16k[hostStart]
	for ufseg := f.unfreeSmall.LowerBoundSegment(hostFR.Start); ufseg.Ok() && ufseg.Start() < hostFR.End; ufseg = ufseg.NextSegment() {
		if ufseg.ValuePtr().refs != 0 {
			return false
		}
		segFR := ufseg.Range().Intersect(hostFR)
		if hostPageSubMask(hostStart, segFR.Start, segFR.End)&^allowed != 0 {
			return false
		}
	}
	return true
}

// claimHostPageGapsLocked inserts refs=0 sentinel segments for any currently
// free gaps inside [hostStart, hostStart+HostPageSize) so concurrent Allocate
// cannot claim them while f.mu is released during a host-page PUNCH_HOLE.
//
// Preconditions: f.mu must be locked; canReleaseHostPageLocked returned true.
func (f *MemoryFile) claimHostPageGapsLocked(hostStart uint64) {
	hostFR := memmap.FileRange{Start: hostStart, End: hostStart + uint64(hostarch.HostPageSize)}
	for gap := f.unfreeSmall.LowerBoundGap(hostFR.Start); gap.Ok() && gap.Start() < hostFR.End; {
		gr := gap.Range().Intersect(hostFR)
		if gr.Length() == 0 {
			gap = gap.NextGap()
			continue
		}
		gap = f.unfreeSmall.Insert(gap, gr, unfreeInfo{refs: 0}).NextGap()
	}
	delete(f.subreleased16k, hostStart)
}

// releaseSmallHostPagesLocked releases small-page waste fr when
// HostPageSize > PageSize, deferring partial host-page holes in
// f.subreleased16k until the entire containing host page has no live or waste
// siblings so Linux shmem_fallocate(PUNCH_HOLE) actually frees the host folio.
//
// Preconditions: f.mu must be locked; it may be unlocked and reacquired.
func (f *MemoryFile) releaseSmallHostPagesLocked(fr memmap.FileRange) {
	hostSize := uint64(hostarch.HostPageSize)
	firstHostStart := hostarch.HostPageRoundDown(fr.Start)
	lastHostStart := hostarch.HostPageRoundDown(fr.End - 1)
	firstHostEnd := firstHostStart + hostSize
	lastHostEnd := lastHostStart + hostSize

	var releaseFR memmap.FileRange
	if firstHostStart == lastHostStart {
		mask := hostPageSubMask(firstHostStart, fr.Start, fr.End)
		if f.canReleaseHostPageLocked(firstHostStart, mask) {
			f.claimHostPageGapsLocked(firstHostStart)
			releaseFR = memmap.FileRange{Start: firstHostStart, End: firstHostEnd}
		} else {
			f.subreleased16k[firstHostStart] |= mask
			return
		}
	} else {
		if fr.Start == firstHostStart {
			releaseFR.Start = firstHostStart
		} else {
			mask := hostPageSubMask(firstHostStart, fr.Start, firstHostEnd)
			if f.canReleaseHostPageLocked(firstHostStart, mask) {
				f.claimHostPageGapsLocked(firstHostStart)
				releaseFR.Start = firstHostStart
			} else {
				f.subreleased16k[firstHostStart] |= mask
				releaseFR.Start = firstHostEnd
			}
		}
		if fr.End == lastHostEnd {
			releaseFR.End = lastHostEnd
		} else {
			mask := hostPageSubMask(lastHostStart, lastHostStart, fr.End)
			if f.canReleaseHostPageLocked(lastHostStart, mask) {
				f.claimHostPageGapsLocked(lastHostStart)
				releaseFR.End = lastHostEnd
			} else {
				f.subreleased16k[lastHostStart] |= mask
				releaseFR.End = lastHostStart
			}
		}
	}

	if releaseFR.Length() == 0 {
		return
	}
	f.mu.Unlock()
	f.decommitOrManuallyZero(releaseFR)
	f.mu.Lock()
	f.unfreeSmall.RemoveFullRange(releaseFR)
}

// reconcileSubreleased16kAfterLoadLocked rebuilds subreleased16k (or reclaims
// 16K-saved subreleased small pages on a 4K host) after importing checkpoint
// metadata, preserving cross-page-size checkpoint compatibility without
// extending MemoryFileMetadataProto.
//
// Preconditions: f.mu must be locked; no waste pages exist (SaveTo drained
// waste before writing metadata).
func (f *MemoryFile) reconcileSubreleased16kAfterLoadLocked() {
	f.subreleased16k = make(map[uint64]uint16)
	chunks := f.chunksLoad()
	hostSize := uint64(hostarch.HostPageSize)
	subpageHost := hostSize > uint64(hostarch.PageSize)

	var toFree []memmap.FileRange
	for i, c := range chunks {
		if c.huge {
			continue
		}
		chunkStart := uint64(i) * chunkSize
		chunkEnd := chunkStart + chunkSize
		for seg := f.unfreeSmall.LowerBoundSegment(chunkStart); seg.Ok() && seg.Start() < chunkEnd; seg = seg.NextSegment() {
			if seg.ValuePtr().refs != 0 {
				continue
			}
			r := seg.Range().Intersect(memmap.FileRange{Start: chunkStart, End: chunkEnd})
			if !subpageHost {
				toFree = append(toFree, r)
				continue
			}
			for off := r.Start; off < r.End; {
				h := hostarch.HostPageRoundDown(off)
				end := min(h+hostSize, r.End)
				f.subreleased16k[h] |= hostPageSubMask(h, off, end)
				off = end
			}
		}
	}
	for _, r := range toFree {
		f.unfreeSmall.RemoveFullRange(r)
	}
	if !subpageHost {
		return
	}
	// If any restored host page has no live siblings (e.g. saved with sibling
	// gaps), release its subreleased segments immediately.
	for h := range f.subreleased16k {
		if f.canReleaseHostPageLocked(h, 0) {
			f.claimHostPageGapsLocked(h)
			f.unfreeSmall.RemoveFullRange(memmap.FileRange{Start: h, End: h + hostSize})
		}
	}
}

func validateAllocAlign(opts AllocOpts, huge bool) (align, phase uint64) {
	if huge || opts.Align <= uint64(hostarch.PageSize) {
		return 0, 0
	}
	if opts.Align&(opts.Align-1) != 0 || opts.Align > chunkSize ||
		opts.Phase >= opts.Align || !hostarch.IsPageAligned(opts.Phase) {
		panic(fmt.Sprintf("invalid allocation alignment/phase: align=%#x phase=%#x", opts.Align, opts.Phase))
	}
	return opts.Align, opts.Phase
}

// PhaseCache returns the EvictableMemoryUser attached to f, creating it with
// newCache on first call.
func (f *MemoryFile) PhaseCache(newCache func() EvictableMemoryUser) EvictableMemoryUser {
	if f == nil {
		return nil
	}
	f.phaseCacheMu.Lock()
	defer f.phaseCacheMu.Unlock()
	if f.phaseCache == nil {
		f.phaseCache = newCache()
	}
	return f.phaseCache
}
