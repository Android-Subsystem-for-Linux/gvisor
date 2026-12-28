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

package mm

import (
	"io"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sync"
)

const defaultPhaseCacheMaxBytes uint64 = 48 << 20 // 48 MiB

var phaseCacheMaxBytesOverride atomic.Uint64

// SetPhaseCacheMaxBytesForTesting overrides the phase-realignment cache LRU
// cap and returns a restore callback. Zero restores defaultPhaseCacheMaxBytes.
func SetPhaseCacheMaxBytesForTesting(maxBytes uint64) (restore func()) {
	prev := phaseCacheMaxBytesOverride.Swap(maxBytes)
	return func() {
		phaseCacheMaxBytesOverride.Store(prev)
	}
}

func phaseCacheMaxBytes() uint64 {
	if v := phaseCacheMaxBytesOverride.Load(); v != 0 {
		return v
	}
	return defaultPhaseCacheMaxBytes
}

// phaseCacheKey identifies one host-page-aligned guest bucket of an immutable
// backing file at a specific (guestVA - fileOff) mod HostPageSize phase.
type phaseCacheKey struct {
	source memmap.ImmutableSourceID
	bucket uint64
	phase  uint64
}

type phaseCacheEntry struct {
	key           phaseCacheKey
	fr            memmap.FileRange
	evictID       uint64
	populatedMask atomic.Uint32
	fillMu        sync.Mutex
	prev          *phaseCacheEntry
	next          *phaseCacheEntry
}

// phaseCache is a shared, LRU-bounded, MemoryFile-evictable cache of
// host-page-realigned copies of immutable read-only file pages (EROFS and
// F_SEAL_WRITE|F_SEAL_SHRINK memfds). Multiple MemoryManagers sharing the same
// MemoryFile share one physical copy per (source, bucket, phase) so misaligned
// .rodata/.rdata segments map as Uniform host pages on 16 KiB host kernels.
type phaseCache struct {
	mf *pgalloc.MemoryFile

	// Lock order: mm.activeMu -> phaseCacheEntry.fillMu -> memmap.File;
	// phaseCache.mu -> MemoryFile.{IncRef,MarkEvictable,MarkUnevictable}.
	// phaseCache.mu is never held across file I/O, Allocate, or DecRef.
	mu          sync.Mutex
	entries     map[phaseCacheKey]*phaseCacheEntry
	byEvictID   map[uint64]*phaseCacheEntry
	lruHead     *phaseCacheEntry
	lruTail     *phaseCacheEntry
	totalBytes  uint64
	nextEvictID uint64
}

var _ pgalloc.EvictableMemoryUser = (*phaseCache)(nil)

func phaseCacheFor(mf *pgalloc.MemoryFile) *phaseCache {
	u := mf.PhaseCache(func() pgalloc.EvictableMemoryUser {
		return &phaseCache{
			mf:        mf,
			entries:   make(map[phaseCacheKey]*phaseCacheEntry),
			byEvictID: make(map[uint64]*phaseCacheEntry),
		}
	})
	if u == nil {
		return nil
	}
	return u.(*phaseCache)
}

func phaseSubMask(subStart, subEnd uint64) uint32 {
	lo := subStart >> hostarch.PageShift
	hi := subEnd >> hostarch.PageShift
	return (uint32(1) << hi) - (uint32(1) << lo)
}

func (c *phaseCache) lruPushFrontLocked(e *phaseCacheEntry) {
	e.prev = nil
	e.next = c.lruHead
	if c.lruHead != nil {
		c.lruHead.prev = e
	} else {
		c.lruTail = e
	}
	c.lruHead = e
}

func (c *phaseCache) lruRemoveLocked(e *phaseCacheEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else if c.lruHead == e {
		c.lruHead = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else if c.lruTail == e {
		c.lruTail = e.prev
	}
	e.prev = nil
	e.next = nil
}

func (c *phaseCache) lruMoveToFrontLocked(e *phaseCacheEntry) {
	if c.lruHead == e {
		return
	}
	c.lruRemoveLocked(e)
	c.lruPushFrontLocked(e)
}

func (c *phaseCache) detachLocked(e *phaseCacheEntry) {
	delete(c.entries, e.key)
	delete(c.byEvictID, e.evictID)
	c.lruRemoveLocked(e)
	c.totalBytes -= e.fr.Length()
}

// Evict implements pgalloc.EvictableMemoryUser.Evict.
func (c *phaseCache) Evict(_ context.Context, er pgalloc.EvictableRange) {
	var toRelease []memmap.FileRange
	c.mu.Lock()
	if uint64(len(c.byEvictID)) <= er.End-er.Start {
		for id, e := range c.byEvictID {
			if id >= er.Start && id < er.End {
				c.detachLocked(e)
				toRelease = append(toRelease, e.fr)
			}
		}
	} else {
		for id := er.Start; id < er.End; id++ {
			if e, ok := c.byEvictID[id]; ok {
				c.detachLocked(e)
				toRelease = append(toRelease, e.fr)
			}
		}
	}
	c.mu.Unlock()
	for _, fr := range toRelease {
		c.mf.DecRef(fr)
	}
}

func copySubrange(mf *pgalloc.MemoryFile, dstFR memmap.FileRange, subStart, subEnd uint64, srcFile memmap.File, srcOff uint64) error {
	length := subEnd - subStart
	srcs, err := srcFile.MapInternal(memmap.FileRange{Start: srcOff, End: srcOff + length}, hostarch.Read)
	if err != nil {
		return err
	}
	dsts, err := mf.MapInternal(memmap.FileRange{Start: dstFR.Start + subStart, End: dstFR.Start + subEnd}, hostarch.Write)
	if err != nil {
		return err
	}
	n, err := safemem.CopySeq(dsts, srcs)
	if err != nil {
		return err
	}
	if n != length {
		return io.ErrShortWrite
	}
	return nil
}

func fillMissingPages(mf *pgalloc.MemoryFile, dstFR memmap.FileRange, subStart, subEnd uint64, populated uint32, srcFile memmap.File, srcOff uint64) error {
	pageSize := uint64(hostarch.PageSize)
	for off := subStart; off < subEnd; {
		bit := uint32(1) << (off >> hostarch.PageShift)
		if populated&bit != 0 {
			off += pageSize
			continue
		}
		runStart := off
		for off < subEnd && populated&(uint32(1)<<(off>>hostarch.PageShift)) == 0 {
			off += pageSize
		}
		if err := copySubrange(mf, dstFR, runStart, off, srcFile, srcOff+(runStart-subStart)); err != nil {
			return err
		}
	}
	return nil
}

// fillExistingEntry populates any missing subpages of a pinned existing entry
// outside c.mu, drops the temporary pin on e.fr, and returns a caller-owned ref
// on the requested subrange.
func (c *phaseCache) fillExistingEntry(
	e *phaseCacheEntry,
	key phaseCacheKey,
	subStart, subEnd uint64,
	wantMask uint32,
	srcFile memmap.File,
	srcOff uint64,
	memCgID uint32,
) (memmap.FileRange, bool) {
	e.fillMu.Lock()
	curMask := e.populatedMask.Load()
	var err error
	if curMask&wantMask != wantMask {
		err = fillMissingPages(c.mf, e.fr, subStart, subEnd, curMask, srcFile, srcOff)
		if err == nil {
			e.populatedMask.Store(curMask | wantMask)
		}
	}
	e.fillMu.Unlock()
	if err != nil {
		c.mf.DecRef(e.fr)
		return memmap.FileRange{}, false
	}
	subFR := memmap.FileRange{Start: e.fr.Start + subStart, End: e.fr.Start + subEnd}
	c.mf.IncRef(subFR, memCgID)
	c.mf.DecRef(e.fr)
	c.mu.Lock()
	if c.entries[key] == e {
		c.lruMoveToFrontLocked(e)
	}
	c.mu.Unlock()
	return subFR, true
}

// insertNewEntry publishes a freshly populated host page into c, returning
// (subFR, true, false) on success or (zero, false, true) if a concurrent
// goroutine inserted the same key first.
func (c *phaseCache) insertNewEntry(
	key phaseCacheKey,
	fr memmap.FileRange,
	subStart, subEnd uint64,
	wantMask uint32,
	memCgID uint32,
) (subFR memmap.FileRange, ok bool, raced bool) {
	subFR = memmap.FileRange{Start: fr.Start + subStart, End: fr.Start + subEnd}
	var evicted []memmap.FileRange

	c.mu.Lock()
	if c.entries[key] != nil {
		c.mu.Unlock()
		c.mf.DecRef(fr)
		return memmap.FileRange{}, false, true
	}
	evictID := c.nextEvictID
	c.nextEvictID++
	entry := &phaseCacheEntry{
		key:     key,
		fr:      fr,
		evictID: evictID,
	}
	entry.populatedMask.Store(wantMask)
	c.entries[key] = entry
	c.byEvictID[evictID] = entry
	c.lruPushFrontLocked(entry)
	c.totalBytes += fr.Length()
	c.mf.IncRef(subFR, memCgID)
	c.mf.MarkEvictable(c, pgalloc.EvictableRange{Start: evictID, End: evictID + 1})

	capBytes := phaseCacheMaxBytes()
	for c.totalBytes > capBytes && c.lruTail != nil && c.lruTail != entry {
		victim := c.lruTail
		c.detachLocked(victim)
		c.mf.MarkUnevictable(c, pgalloc.EvictableRange{Start: victim.evictID, End: victim.evictID + 1})
		evicted = append(evicted, victim.fr)
	}
	c.mu.Unlock()

	for _, evFR := range evicted {
		c.mf.DecRef(evFR)
	}
	return subFR, true, false
}

// getOrPopulate returns a caller-referenced subrange of a host-page-aligned
// MemoryFile page containing the immutable bytes for chunkAR (which must lie
// within a single HostPageSize guest host page).
func (c *phaseCache) getOrPopulate(
	source memmap.ImmutableSourceID,
	fileStart uint64,
	chunkAR hostarch.AddrRange,
	srcFile memmap.File,
	srcOff uint64,
	memCgID uint32,
) (memmap.FileRange, bool) {
	hostSize := uint64(hostarch.HostPageSize)
	phase := hostarch.HostPageOffset(uint64(chunkAR.Start) - fileStart)
	key := phaseCacheKey{
		source: source,
		bucket: (fileStart + phase) >> hostarch.HostPageShift,
		phase:  phase,
	}
	subStart := hostarch.HostPageOffset(uint64(chunkAR.Start))
	subEnd := subStart + uint64(chunkAR.Length())
	wantMask := phaseSubMask(subStart, subEnd)

	for {
		c.mu.Lock()
		if e := c.entries[key]; e != nil {
			if e.populatedMask.Load()&wantMask == wantMask {
				c.lruMoveToFrontLocked(e)
				subFR := memmap.FileRange{Start: e.fr.Start + subStart, End: e.fr.Start + subEnd}
				c.mf.IncRef(subFR, memCgID)
				c.mu.Unlock()
				return subFR, true
			}
			// Pin the full host page while filling missing subpages outside c.mu.
			c.mf.IncRef(e.fr, 0)
			c.mu.Unlock()
			return c.fillExistingEntry(e, key, subStart, subEnd, wantMask, srcFile, srcOff, memCgID)
		}
		c.mu.Unlock()

		fr, err := c.mf.Allocate(hostSize, pgalloc.AllocOpts{
			Kind:    usage.PageCache,
			MemCgID: memCgID,
			Mode:    pgalloc.AllocateAndWritePopulate,
			Align:   hostSize,
			Phase:   0,
		})
		if err != nil {
			return memmap.FileRange{}, false
		}
		if err := copySubrange(c.mf, fr, subStart, subEnd, srcFile, srcOff); err != nil {
			c.mf.DecRef(fr)
			return memmap.FileRange{}, false
		}
		subFR, ok, raced := c.insertNewEntry(key, fr, subStart, subEnd, wantMask, memCgID)
		if raced {
			continue
		}
		return subFR, ok
	}
}

func (mm *MemoryManager) phaseCacheTarget(vma *vma, reqAR hostarch.AddrRange, at hostarch.AccessType) (*phaseCache, memmap.ImmutableSourceID, hostarch.AddrRange, bool) {
	if hostarch.HostPageSize <= hostarch.PageSize ||
		!mm.mf.ShouldCacheEvictable() ||
		vma.effectivePerms.Execute ||
		at.Write ||
		(!vma.private && vma.effectivePerms.Write) {
		return nil, memmap.ImmutableSourceID{}, hostarch.AddrRange{}, false
	}
	imm, ok := vma.mappable.(memmap.ImmutableSource)
	if !ok {
		return nil, memmap.ImmutableSourceID{}, hostarch.AddrRange{}, false
	}
	sourceID, ok := imm.ImmutableSourceID()
	if !ok {
		return nil, memmap.ImmutableSourceID{}, hostarch.AddrRange{}, false
	}
	cache := phaseCacheFor(mm.mf)
	if cache == nil {
		return nil, memmap.ImmutableSourceID{}, hostarch.AddrRange{}, false
	}
	repairStart := hostarch.Addr(hostarch.HostPageRoundDown(uint64(reqAR.Start)))
	repairEnd := reqAR.End
	if up, ok := hostarch.HostPageRoundUp(uint64(reqAR.End)); ok {
		repairEnd = hostarch.Addr(up)
	}
	return cache, sourceID, hostarch.AddrRange{Start: repairStart, End: repairEnd}, true
}

// insertTranslatedPMAsLocked installs PMAs for ts returned by
// vma.mappable.Translate, routing phase-misaligned read-only translations of
// immutable sources through the shared host-page phase-realignment cache on
// hosts with HostPageSize > PageSize.
//
// +checklocksread:mm.mappingMu
// +checklocks:mm.activeMu
func (mm *MemoryManager) insertTranslatedPMAsLocked(
	vseg vmaIterator,
	pgap pmaGapIterator,
	reqAR hostarch.AddrRange,
	at hostarch.AccessType,
	ts []memmap.Translation,
	memCgID uint32,
) (pseg pmaIterator, firstStart hostarch.Addr, lastEnd hostarch.Addr) {
	vma := vseg.ValuePtr()
	cache, sourceID, repairAR, usePhaseCache := mm.phaseCacheTarget(vma, reqAR, at)

	haveFirst := false
	insertOne := func(ar hostarch.AddrRange, file memmap.File, off uint64, translatePerms hostarch.AccessType, hasRef bool) {
		newpma := pma{
			file:           file,
			off:            off,
			translatePerms: translatePerms,
			effectivePerms: vma.effectivePerms.Intersect(translatePerms),
			maxPerms:       vma.maxPerms.Intersect(translatePerms),
		}
		if vma.private {
			newpma.effectivePerms.Write = false
			newpma.maxPerms.Write = false
			newpma.needCOW = true
		}
		mm.addRSSLocked(ar)
		if !hasRef {
			file.IncRef(memmap.FileRange{Start: off, End: off + uint64(ar.Length())}, memCgID)
		}
		pseg = mm.pmas.Insert(pgap, ar, newpma)
		pgap = pseg.NextGap()
		if !haveFirst {
			firstStart = ar.Start
			haveFirst = true
		}
		lastEnd = ar.End
	}

	hostSize := hostarch.Addr(hostarch.HostPageSize)
	for _, t := range ts {
		newpmaAR := vseg.addrRangeOf(t.Source)
		if !usePhaseCache || hostarch.HostPageOffset(uint64(newpmaAR.Start)) == hostarch.HostPageOffset(t.Offset) {
			insertOne(newpmaAR, t.File, t.Offset, t.Perms, false)
			continue
		}
		subAR := newpmaAR.Intersect(repairAR)
		if subAR.Length() == 0 {
			continue
		}
		for cur := subAR.Start; cur < subAR.End; {
			bucketEnd := hostarch.Addr(hostarch.HostPageRoundDown(uint64(cur))) + hostSize
			if bucketEnd > subAR.End || bucketEnd <= cur {
				bucketEnd = subAR.End
			}
			chunkAR := hostarch.AddrRange{Start: cur, End: bucketEnd}
			delta := uint64(cur - newpmaAR.Start)
			fileStart := t.Source.Start + delta
			srcOff := t.Offset + delta
			if cachedFR, ok := cache.getOrPopulate(sourceID, fileStart, chunkAR, t.File, srcOff, memCgID); ok {
				insertOne(chunkAR, mm.mf, cachedFR.Start, t.Perms, true)
			} else {
				insertOne(chunkAR, t.File, srcOff, t.Perms, false)
			}
			cur = bucketEnd
		}
	}
	return pseg, firstStart, lastEnd
}
