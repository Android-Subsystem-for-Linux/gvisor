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
	"math"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/memutil"
	"gvisor.dev/gvisor/pkg/safemem"
	"gvisor.dev/gvisor/pkg/sentry/fsutil"
	"gvisor.dev/gvisor/pkg/sentry/memmap"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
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

func newPromotedTestFileWithLimit(t *testing.T, initialSize, maxPages uint64) (*regularFile, int) {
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
	pages := offsetPageEnd(int64(initialSize)) >> hostarch.PageShift
	fs := &filesystem{
		maxSizeInPages: maxPages,
	}
	fs.pagesUsed.Store(pages)
	fs.inodesUsed.Store(1)
	fs.promotedHostMemfds.Store(1)
	rf := &regularFile{
		hostMemfd: mcf,
		memfd:     true,
	}
	rf.inode.fs = fs
	rf.inode.impl = rf
	rf.size.Store(initialSize)
	rf.pages.Store(pages)
	t.Cleanup(func() {
		mcf.MappableRelease()
	})
	return rf, fd
}

func newPromotedTestFile(t *testing.T, initialSize uint64) (*regularFile, int) {
	t.Helper()
	return newPromotedTestFileWithLimit(t, initialSize, math.MaxUint64)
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

func TestHostMemFDQuotaAndStatBlocks(t *testing.T) {
	page := uint64(hostarch.PageSize)
	rf, _ := newPromotedTestFileWithLimit(t, page, 3)

	// Initial accounting: 1 page used, st_blocks reflects 1 page.
	var st linux.Statx
	rf.inode.statTo(&st)
	if want := page / 512; st.Blocks != want {
		t.Fatalf("initial st_blocks = %d, want %d", st.Blocks, want)
	}
	if got := rf.inode.fs.pagesUsed.Load(); got != 1 {
		t.Fatalf("initial pagesUsed = %d, want 1", got)
	}

	// Grow within quota (1 -> 3 pages) succeeds.
	rf.inode.mu.Lock()
	if err := rf.truncateNoTimeUpdateLocked(3 * page); err != nil {
		rf.inode.mu.Unlock()
		t.Fatalf("truncateNoTimeUpdateLocked(3 pages): %v", err)
	}
	rf.inode.mu.Unlock()
	if got := rf.inode.fs.pagesUsed.Load(); got != 3 {
		t.Fatalf("pagesUsed after grow = %d, want 3", got)
	}

	// Grow past quota (3 -> 4 pages) returns ENOSPC and preserves size/accounting.
	rf.inode.mu.Lock()
	err := rf.truncateNoTimeUpdateLocked(4 * page)
	rf.inode.mu.Unlock()
	if err != linuxerr.ENOSPC {
		t.Fatalf("truncateNoTimeUpdateLocked(4 pages) err = %v, want ENOSPC", err)
	}
	if got := rf.size.Load(); got != 3*page {
		t.Fatalf("size after ENOSPC grow = %d, want %d", got, 3*page)
	}
	if got := rf.inode.fs.pagesUsed.Load(); got != 3 {
		t.Fatalf("pagesUsed after ENOSPC grow = %d, want 3", got)
	}

	// Shrink (3 -> 1 page) returns quota to filesystem.
	rf.inode.mu.Lock()
	if err := rf.truncateNoTimeUpdateLocked(page); err != nil {
		rf.inode.mu.Unlock()
		t.Fatalf("truncateNoTimeUpdateLocked(1 page): %v", err)
	}
	rf.inode.mu.Unlock()
	if got := rf.inode.fs.pagesUsed.Load(); got != 1 {
		t.Fatalf("pagesUsed after shrink = %d, want 1", got)
	}

	// WriteFromBlocks past quota writes only up to available quota (partial write),
	// and a subsequent write past quota returns ENOSPC.
	payload := make([]byte, 3*page)
	rf.inode.mu.Lock()
	rw := regularFileReadWriter{file: rf, off: page}
	n, err := rw.WriteFromBlocks(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(payload)))
	rf.inode.mu.Unlock()
	if err != nil || n != 2*page {
		t.Fatalf("WriteFromBlocks partial = (%d, %v), want (%d, nil)", n, err, 2*page)
	}
	if got := rf.inode.fs.pagesUsed.Load(); got != 3 {
		t.Fatalf("pagesUsed after partial write = %d, want 3", got)
	}
	rf.inode.mu.Lock()
	rw = regularFileReadWriter{file: rf, off: 3 * page}
	n, err = rw.WriteFromBlocks(safemem.BlockSeqOf(safemem.BlockFromSafeSlice(payload[:page])))
	rf.inode.mu.Unlock()
	if err != linuxerr.ENOSPC || n != 0 {
		t.Fatalf("WriteFromBlocks at quota = (%d, %v), want (0, ENOSPC)", n, err)
	}

	// PrepareSave rejects filesystems with live promoted hostMemfds.
	if err := rf.inode.fs.PrepareSave(context.Background(), vfs.PrepareSaveOptions{}); err == nil {
		t.Fatal("PrepareSave succeeded with live promoted hostMemfd, want error")
	}

	// Unaccounted cleanup on inode release clears pagesUsed and promotedHostMemfds.
	rf.inode.refs.InitRefs()
	rf.inode.decRef(context.Background())
	if got := rf.inode.fs.pagesUsed.Load(); got != 0 {
		t.Fatalf("pagesUsed after decRef = %d, want 0", got)
	}
	if got := rf.inode.fs.promotedHostMemfds.Load(); got != 0 {
		t.Fatalf("promotedHostMemfds after decRef = %d, want 0", got)
	}
}

func TestHostMemFDDowngradeAndSealAtomic(t *testing.T) {
	page := uint64(hostarch.PageSize)
	rf, fd := newPromotedTestFile(t, page)

	// Populate a shared read-only mapping in MmapCachedFile before sealing.
	if _, err := rf.hostMemfd.MapInternal(memmap.FileRange{Start: 0, End: page}, hostarch.Read); err != nil {
		t.Fatalf("MapInternal(Read) before seal: %v", err)
	}

	// Atomically downgrade cached mappings and apply F_SEAL_WRITE under mapsMu.
	err := rf.hostMemfd.DowngradeAndSeal(func(hfd int) error {
		_, err := unix.FcntlInt(uintptr(hfd), linux.F_ADD_SEALS, linux.F_SEAL_WRITE)
		return err
	})
	if err != nil {
		t.Fatalf("DowngradeAndSeal: %v", err)
	}
	seals, err := unix.FcntlInt(uintptr(fd), linux.F_GET_SEALS, 0)
	if err != nil || seals&linux.F_SEAL_WRITE == 0 {
		t.Fatalf("F_GET_SEALS = (%#x, %v), want F_SEAL_WRITE set", seals, err)
	}
	// Subsequent read-only MapInternal succeeds via MAP_PRIVATE; writable fails with EPERM.
	if _, err := rf.hostMemfd.MapInternal(memmap.FileRange{Start: 0, End: page}, hostarch.Read); err != nil {
		t.Fatalf("MapInternal(Read) after DowngradeAndSeal: %v", err)
	}
	if _, err := rf.hostMemfd.MapInternal(memmap.FileRange{Start: 0, End: page}, hostarch.Write); err != unix.EPERM {
		t.Fatalf("MapInternal(Write) after DowngradeAndSeal = %v, want EPERM", err)
	}
}

func TestWriteSealedConfigureMMapClearsMaxPermsWrite(t *testing.T) {
	ctx := context.Background()
	rf, _ := newPromotedTestFile(t, uint64(hostarch.PageSize))
	rf.seals = linux.F_SEAL_WRITE

	var vfsObj vfs.VirtualFilesystem
	if err := vfsObj.Init(ctx); err != nil {
		t.Fatalf("vfsObj.Init: %v", err)
	}
	rf.inode.fs.vfsfs.Init(&vfsObj, &FilesystemType{}, rf.inode.fs)
	var d dentry
	d.inode = &rf.inode
	d.vfsd.Init(&d)
	rf.inode.refs.InitRefs()
	mnt := vfsObj.NewDisconnectedMount(&rf.inode.fs.vfsfs, &d.vfsd, &vfs.MountOptions{})
	var fd regularFileFD
	if err := fd.vfsfd.Init(&fd, linux.O_RDWR, nil, mnt, &d.vfsd, &vfs.FileDescriptionOptions{}); err != nil {
		t.Fatalf("vfsfd.Init: %v", err)
	}

	// Shared writable mmap on a write-sealed file fails with EPERM.
	rwOpts := memmap.MMapOpts{
		Length:   uint64(hostarch.PageSize),
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	}
	if err := fd.ConfigureMMap(ctx, &rwOpts); err != linuxerr.EPERM {
		t.Fatalf("ConfigureMMap(MAP_SHARED, RW) = %v, want EPERM", err)
	}

	// Shared read-only mmap on an O_RDWR write-sealed file clears MaxPerms.Write.
	roOpts := memmap.MMapOpts{
		Length:   uint64(hostarch.PageSize),
		Perms:    hostarch.Read,
		MaxPerms: hostarch.ReadWrite,
	}
	if err := fd.ConfigureMMap(ctx, &roOpts); err != nil {
		t.Fatalf("ConfigureMMap(MAP_SHARED, R) = %v, want nil", err)
	}
	if roOpts.MaxPerms.Write {
		t.Fatal("ConfigureMMap(MAP_SHARED, R) left MaxPerms.Write=true on F_SEAL_WRITE file")
	}
}
