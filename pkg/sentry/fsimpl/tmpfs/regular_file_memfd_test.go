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

//go:build linux

package tmpfs

import (
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/fsutil"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
)

type checkingMappingSpace struct {
	fd    int
	onInv func(ar hostarch.AddrRange, hostSize int64)
}

func (ms *checkingMappingSpace) Invalidate(ar hostarch.AddrRange, _ memmap.InvalidateOpts) {
	var st unix.Stat_t
	if err := unix.Fstat(ms.fd, &st); err != nil {
		panic(err)
	}
	ms.onInv(ar, st.Size)
}

func newPromotedTestFile(t *testing.T, initialSize uint64) (*regularFile, int) {
	t.Helper()
	fd, err := memutil.CreateMemFD("tmpfs-memfd-test", linux.MFD_CLOEXEC|linux.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	if err := unix.Ftruncate(fd, int64(initialSize)); err != nil {
		_ = unix.Close(fd)
		t.Fatalf("Ftruncate: %v", err)
	}
	mcf := &fsutil.MmapCachedFile{}
	mcf.SetFD(fd)
	rf := &regularFile{
		hostMemfd: mcf,
		memfd:     true,
	}
	rf.inode.impl = rf
	rf.size.Store(initialSize)
	t.Cleanup(func() {
		mcf.MappableRelease()
	})
	return rf, fd
}

func TestHostMemFDTruncateInvalidatesBeforeFtruncate(t *testing.T) {
	oldSize := uint64(4 * hostarch.PageSize)
	newSize := uint64(hostarch.PageSize)
	rf, fd := newPromotedTestFile(t, oldSize)
	var called atomic.Bool
	var sawHostSize atomic.Int64
	var sawGuestSize atomic.Uint64
	ms := &checkingMappingSpace{
		fd: fd,
		onInv: func(ar hostarch.AddrRange, hostSize int64) {
			called.Store(true)
			sawHostSize.Store(hostSize)
			sawGuestSize.Store(rf.size.Load())
		},
	}
	ar := hostarch.AddrRange{Start: 0, End: hostarch.Addr(oldSize)}
	rf.mapsMu.Lock()
	rf.mappings.AddMapping(ms, ar, 0, false)
	rf.mapsMu.Unlock()

	rf.inode.mu.Lock()
	err := rf.truncateNoTimeUpdateLocked(newSize)
	rf.inode.mu.Unlock()
	if err != nil {
		t.Fatalf("truncateNoTimeUpdateLocked(%d): %v", newSize, err)
	}
	if !called.Load() {
		t.Fatal("Invalidate was not called during hostMemfd shrink")
	}
	if got := sawHostSize.Load(); got != int64(oldSize) {
		t.Fatalf("host memfd size during Invalidate = %d, want %d", got, oldSize)
	}
	if got := sawGuestSize.Load(); got != newSize {
		t.Fatalf("rf.size during Invalidate = %d, want %d", got, newSize)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatalf("Fstat: %v", err)
	}
	if st.Size != int64(newSize) {
		t.Fatalf("host memfd size after shrink = %d, want %d", st.Size, newSize)
	}
}

func TestHostMemFDTruncateFailureRollsBackSize(t *testing.T) {
	oldSize := uint64(4 * hostarch.PageSize)
	newSize := uint64(hostarch.PageSize)
	rf, fd := newPromotedTestFile(t, oldSize)
	if _, err := unix.FcntlInt(uintptr(fd), linux.F_ADD_SEALS, linux.F_SEAL_SHRINK); err != nil {
		t.Fatalf("F_ADD_SEALS(F_SEAL_SHRINK): %v", err)
	}

	rf.inode.mu.Lock()
	err := rf.truncateNoTimeUpdateLocked(newSize)
	rf.inode.mu.Unlock()
	if err != unix.EPERM {
		t.Fatalf("truncateNoTimeUpdateLocked error = %v, want EPERM", err)
	}
	if got := rf.size.Load(); got != oldSize {
		t.Fatalf("rf.size after failed shrink = %d, want %d", got, oldSize)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatalf("Fstat: %v", err)
	}
	if st.Size != int64(oldSize) {
		t.Fatalf("host memfd size after failed shrink = %d, want %d", st.Size, oldSize)
	}
}

func TestHostMemFDTruncateConcurrentInvalidate(t *testing.T) {
	maxSize := uint64(4 * hostarch.PageSize)
	minSize := uint64(hostarch.PageSize)
	const iters = 64
	rf, fd := newPromotedTestFile(t, maxSize)
	var earlyTruncate atomic.Bool
	ms := &checkingMappingSpace{
		fd: fd,
		onInv: func(ar hostarch.AddrRange, hostSize int64) {
			if hostSize < int64(ar.End) {
				earlyTruncate.Store(true)
			}
		},
	}
	fullAR := hostarch.AddrRange{Start: 0, End: hostarch.Addr(maxSize)}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, hostarch.PageSize)
		for range iters {
			rf.mapsMu.Lock()
			rf.mappings.AddMapping(ms, fullAR, 0, false)
			rf.mapsMu.Unlock()

			rw := regularFileReadWriter{file: rf, off: 0}
			_, _ = rw.ReadToBlocks(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(buf)))

			rf.mapsMu.Lock()
			rf.mappings.RemoveMapping(ms, fullAR, 0, false)
			rf.mapsMu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		for i := range iters {
			target := uint64(minSize)
			if i%2 == 1 {
				target = maxSize
			}
			rf.inode.mu.Lock()
			if err := rf.truncateNoTimeUpdateLocked(target); err != nil {
				rf.inode.mu.Unlock()
				t.Errorf("truncateNoTimeUpdateLocked(%d): %v", target, err)
				return
			}
			rf.inode.mu.Unlock()
		}
	}()
	wg.Wait()
	if earlyTruncate.Load() {
		t.Fatal("observed host memfd shrunk before Invalidate completed")
	}
}
