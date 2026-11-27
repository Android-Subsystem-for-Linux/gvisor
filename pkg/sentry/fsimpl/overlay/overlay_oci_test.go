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

package overlay

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/tmpfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/ktime"
	"gvisor.dev/gvisor/pkg/sentry/pgalloc"
	"gvisor.dev/gvisor/pkg/sentry/uniqueid"
	"gvisor.dev/gvisor/pkg/sentry/usage"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
)

var initUsageOnce sync.Once

const countingFSName = "counting_tmpfs"

type layerCounters struct {
	stats         atomic.Int64
	whiteoutStats atomic.Int64
	getDentries   atomic.Int64
	opens         atomic.Int64
}

func (c *layerCounters) reset() {
	c.stats.Store(0)
	c.whiteoutStats.Store(0)
	c.getDentries.Store(0)
	c.opens.Store(0)
}

type countingFSType struct{}

func (countingFSType) Name() string            { return countingFSName }
func (countingFSType) Release(context.Context) {}

func (fstype countingFSType) GetFilesystem(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, source string, opts vfs.GetFilesystemOptions) (*vfs.Filesystem, *vfs.Dentry, error) {
	counters, _ := opts.InternalData.(*layerCounters)
	if counters == nil {
		counters = &layerCounters{}
	}
	innerMnt, err := vfsObj.MountDisconnected(ctx, creds, source, tmpfs.Name, &vfs.MountOptions{})
	if err != nil {
		return nil, nil, err
	}
	cfs := &countingFS{
		FilesystemImpl: innerMnt.Filesystem().Impl(),
		vfsObj:         vfsObj,
		innerMnt:       innerMnt,
		counters:       counters,
	}
	cfs.vfsfs.Init(vfsObj, fstype, cfs)
	root := innerMnt.Root()
	root.IncRef()
	return &cfs.vfsfs, root, nil
}

type countingFS struct {
	vfsfs vfs.Filesystem
	vfs.FilesystemImpl
	vfsObj   *vfs.VirtualFilesystem
	innerMnt *vfs.Mount
	counters *layerCounters
}

func (fs *countingFS) Release(ctx context.Context) {
	fs.innerMnt.DecRef(ctx)
}

func (fs *countingFS) GetDentryAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.GetDentryOptions) (*vfs.Dentry, error) {
	fs.counters.getDentries.Add(1)
	return fs.FilesystemImpl.GetDentryAt(ctx, rp, opts)
}

func (fs *countingFS) StatAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.StatOptions) (linux.Statx, error) {
	fs.counters.stats.Add(1)
	if !rp.Done() && strings.HasPrefix(rp.Component(), ociWhiteoutPrefix) {
		fs.counters.whiteoutStats.Add(1)
	}
	return fs.FilesystemImpl.StatAt(ctx, rp, opts)
}

func (fs *countingFS) OpenAt(ctx context.Context, rp *vfs.ResolvingPath, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	fs.counters.opens.Add(1)
	startVD := vfs.MakeVirtualDentry(fs.innerMnt, rp.Start())
	var rel string
	if !rp.Done() {
		var comps []string
		for !rp.Done() {
			comps = append(comps, rp.Component())
			rp.Advance()
		}
		rel = strings.Join(comps, "/")
		if rp.MustBeDir() {
			rel += "/"
		}
	}
	return fs.vfsObj.OpenAt(ctx, rp.Credentials(), &vfs.PathOperation{
		Root:  startVD,
		Start: startVD,
		Path:  fspath.Parse(rel),
	}, &opts)
}

type overlayTestEnv struct {
	tb      testing.TB
	ctx     context.Context
	clock   *ktime.SyntheticClock
	vfsObj  *vfs.VirtualFilesystem
	creds   *auth.Credentials
	userNS  *auth.UserNamespace
	mf      *pgalloc.MemoryFile
	mntns   *vfs.MountNamespace
	overlay *vfs.Mount
	root    vfs.VirtualDentry
	upper   *vfs.Mount
	lowers  []*vfs.Mount
	upperC  *layerCounters
	lowerCs []*layerCounters
}

func newOverlayTestEnv(tb testing.TB, numLowers int, maxCached uint64, setup func(env *overlayTestEnv), creatorCredsFn func(env *overlayTestEnv) *auth.Credentials) *overlayTestEnv {
	tb.Helper()
	initUsageOnce.Do(func() {
		if err := usage.Init(); err != nil {
			tb.Fatalf("usage.Init: %v", err)
		}
	})
	mfFile, err := os.CreateTemp(tb.TempDir(), "overlay-mf")
	if err != nil {
		tb.Fatalf("CreateTemp: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(mfFile, pgalloc.MemoryFileOpts{})
	if err != nil {
		_ = mfFile.Close()
		tb.Fatalf("NewMemoryFile: %v", err)
	}

	userNS := auth.NewRootUserNamespace()
	creds := auth.NewRootCredentials(userNS)
	clock := &ktime.SyntheticClock{}
	ctx := context.WithValues(context.Background(), map[any]any{
		pgalloc.CtxMemoryFile:     mf,
		ktime.CtxRealtimeClock:    clock,
		auth.CtxCredentials:       creds,
		uniqueid.CtxInotifyCookie: uint32(1),
	})

	vfsObj := &vfs.VirtualFilesystem{}
	if err := vfsObj.Init(ctx); err != nil {
		mf.Destroy()
		tb.Fatalf("VFS.Init: %v", err)
	}
	vfsObj.MustRegisterFilesystemType(tmpfs.Name, &tmpfs.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	vfsObj.MustRegisterFilesystemType(countingFSName, countingFSType{}, &vfs.RegisterFilesystemTypeOptions{})
	vfsObj.MustRegisterFilesystemType(Name, &FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})

	mntns, err := vfsObj.NewMountNamespace(ctx, creds, "", tmpfs.Name, &vfs.MountOptions{}, nil)
	if err != nil {
		vfsObj.Release(ctx)
		mf.Destroy()
		tb.Fatalf("NewMountNamespace: %v", err)
	}
	ctx = vfs.WithMountNamespace(ctx, mntns)

	env := &overlayTestEnv{
		tb:     tb,
		ctx:    ctx,
		clock:  clock,
		vfsObj: vfsObj,
		creds:  creds,
		userNS: userNS,
		mf:     mf,
		mntns:  mntns,
		upperC: &layerCounters{},
	}

	env.upper, err = vfsObj.MountDisconnected(ctx, creds, "upper", countingFSName, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{InternalMount: true, InternalData: env.upperC},
	})
	if err != nil {
		tb.Fatalf("mount upper: %v", err)
	}

	for i := 0; i < numLowers; i++ {
		lc := &layerCounters{}
		mnt, err := vfsObj.MountDisconnected(ctx, creds, fmt.Sprintf("lower%d", i), countingFSName, &vfs.MountOptions{
			ReadOnly:             true,
			GetFilesystemOptions: vfs.GetFilesystemOptions{InternalMount: true, InternalData: lc},
		})
		if err != nil {
			tb.Fatalf("mount lower %d: %v", i, err)
		}
		env.lowers = append(env.lowers, mnt)
		env.lowerCs = append(env.lowerCs, lc)
	}

	if setup != nil {
		setup(env)
	}

	mountCreds := creds
	mountCtx := ctx
	if creatorCredsFn != nil {
		mountCreds = creatorCredsFn(env)
		mountCtx = auth.ContextWithCredentials(ctx, mountCreds)
	}

	opts := FilesystemOptions{
		UpperRoot:         vfs.MakeVirtualDentry(env.upper, env.upper.Root()),
		OCIWhiteouts:      true,
		MaxCachedDentries: maxCached,
	}
	for _, mnt := range env.lowers {
		opts.LowerRoots = append(opts.LowerRoots, vfs.MakeVirtualDentry(mnt, mnt.Root()))
	}
	env.overlay, err = vfsObj.MountDisconnected(mountCtx, mountCreds, "overlay", Name, &vfs.MountOptions{
		GetFilesystemOptions: vfs.GetFilesystemOptions{
			InternalMount: true,
			InternalData:  opts,
		},
	})
	if err != nil {
		tb.Fatalf("mount overlay: %v", err)
	}
	env.root = vfs.MakeVirtualDentry(env.overlay, env.overlay.Root())
	env.root.IncRef()

	tb.Cleanup(func() {
		env.root.DecRef(ctx)
		env.overlay.DecRef(ctx)
		env.upper.DecRef(ctx)
		for _, mnt := range env.lowers {
			mnt.DecRef(ctx)
		}
		env.mntns.DecRef(ctx)
		env.vfsObj.Release(ctx)
		env.mf.Destroy()
	})

	env.resetCounters()
	return env
}

func (e *overlayTestEnv) resetCounters() {
	e.upperC.reset()
	for _, lc := range e.lowerCs {
		lc.reset()
	}
}

func (e *overlayTestEnv) layerRoot(mnt *vfs.Mount) vfs.VirtualDentry {
	return vfs.MakeVirtualDentry(mnt, mnt.Root())
}

// innerMountOf returns the writable backing tmpfs mount for populating layers
// before mounting the overlay.
func (e *overlayTestEnv) innerMountOf(mnt *vfs.Mount) *vfs.Mount {
	return mnt.Filesystem().Impl().(*countingFS).innerMnt
}

func (e *overlayTestEnv) mkdirInLayer(mnt *vfs.Mount, rel string, mode linux.FileMode) {
	e.tb.Helper()
	im := e.innerMountOf(mnt)
	root := vfs.MakeVirtualDentry(im, im.Root())
	if err := e.vfsObj.MkdirAt(e.ctx, e.creds, &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse(rel),
	}, &vfs.MkdirOptions{Mode: mode}); err != nil {
		e.tb.Fatalf("mkdirInLayer(%q): %v", rel, err)
	}
}

func (e *overlayTestEnv) createFileInLayer(mnt *vfs.Mount, rel string) {
	e.tb.Helper()
	im := e.innerMountOf(mnt)
	root := vfs.MakeVirtualDentry(im, im.Root())
	fd, err := e.vfsObj.OpenAt(e.ctx, e.creds, &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse(rel),
	}, &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0o644,
	})
	if err != nil {
		e.tb.Fatalf("createFileInLayer(%q): %v", rel, err)
	}
	fd.DecRef(e.ctx)
}

func (e *overlayTestEnv) chmodInLayer(mnt *vfs.Mount, rel string, mode linux.FileMode) {
	e.tb.Helper()
	im := e.innerMountOf(mnt)
	root := vfs.MakeVirtualDentry(im, im.Root())
	if err := e.vfsObj.SetStatAt(e.ctx, e.creds, &vfs.PathOperation{
		Root:  root,
		Start: root,
		Path:  fspath.Parse(rel),
	}, &vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: uint16(mode)},
	}); err != nil {
		e.tb.Fatalf("chmodInLayer(%q): %v", rel, err)
	}
}

func (e *overlayTestEnv) pop(rel string) *vfs.PathOperation {
	return &vfs.PathOperation{
		Root:  e.root,
		Start: e.root,
		Path:  fspath.Parse(rel),
	}
}

func (e *overlayTestEnv) newContext() context.Context {
	base := context.WithValues(context.Background(), map[any]any{
		pgalloc.CtxMemoryFile:     e.mf,
		ktime.CtxRealtimeClock:    e.clock,
		auth.CtxCredentials:       e.creds,
		uniqueid.CtxInotifyCookie: uint32(1),
	})
	return vfs.WithMountNamespace(base, e.mntns)
}

func (e *overlayTestEnv) stat(rel string) (linux.Statx, error) {
	return e.statWithCtx(e.ctx, rel)
}

func (e *overlayTestEnv) statWithCtx(ctx context.Context, rel string) (linux.Statx, error) {
	return e.vfsObj.StatAt(ctx, e.creds, e.pop(rel), &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
}

func TestOCIWhiteoutSkipsBottomMostLowerOnly(t *testing.T) {
	env := newOverlayTestEnv(t, 3, 256, func(env *overlayTestEnv) {
		for _, m := range env.lowers {
			env.mkdirInLayer(m, "dir", 0o755)
		}
		env.createFileInLayer(env.lowers[2], "dir/deep")
	}, nil)

	// Warm /dir once so subsequent lookups only hit layer lookups for children.
	if _, err := env.stat("dir"); err != nil {
		t.Fatalf("stat(dir): %v", err)
	}
	env.resetCounters()

	// Single negative lookup: bottom-most lower layer (index 2) must NEVER get
	// a .wh.* StatAt, whereas non-bottom lowers (0, 1) check whiteouts until
	// the scan threshold is reached.
	if _, err := env.stat("dir/missing0"); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("stat(dir/missing0) err = %v, want ENOENT", err)
	}
	if got := env.lowerCs[2].whiteoutStats.Load(); got != 0 {
		t.Fatalf("bottom-most lower whiteoutStats = %d, want 0", got)
	}
	for i := 0; i < 2; i++ {
		if got := env.lowerCs[i].whiteoutStats.Load(); got != 1 {
			t.Fatalf("lower[%d] whiteoutStats after 1 miss = %d, want 1", i, got)
		}
	}

	// Verify deep-layer file still resolves without bottom-most whiteout stats.
	if _, err := env.stat("dir/deep"); err != nil {
		t.Fatalf("stat(dir/deep): %v", err)
	}
	if got := env.lowerCs[2].whiteoutStats.Load(); got != 0 {
		t.Fatalf("bottom-most lower whiteoutStats after deep lookup = %d, want 0", got)
	}
}

func TestOCIWhiteoutUpperStillCheckedWhenPureUpper(t *testing.T) {
	// Verifies the critical invariant: an upper directory with len(lowerVDs)==0
	// (such as a renamed merged directory marked opaque on disk while keeping a
	// leftover .wh.a file) MUST still check upper whiteouts so creating 'a'
	// unlinks .wh.a instead of leaving both 'a' and '.wh.a' on disk.
	env := newOverlayTestEnv(t, 1, 64, func(env *overlayTestEnv) {
		env.mkdirInLayer(env.lowers[0], "dir", 0o755)
		env.createFileInLayer(env.lowers[0], "dir/a")
		env.createFileInLayer(env.lowers[0], "dir/keep")
	}, nil)

	if err := env.vfsObj.UnlinkAt(env.ctx, env.creds, env.pop("dir/a")); err != nil {
		t.Fatalf("UnlinkAt(dir/a): %v", err)
	}
	if err := env.vfsObj.RenameAt(env.ctx, env.creds, env.pop("dir"), env.pop("dir2"), &vfs.RenameOptions{}); err != nil {
		t.Fatalf("RenameAt(dir -> dir2): %v", err)
	}
	// Evict the overlay dentry cache so the next lookup reloads dir2 from upper
	// (which is marked trusted.overlay.opaque="y", giving len(dir2.lowerVDs)==0)
	// while upper/dir2/.wh.a still exists on disk.
	if err := env.overlay.Filesystem().Impl().DrainDentryCache(env.ctx); err != nil {
		t.Fatalf("DrainDentryCache: %v", err)
	}

	// Creating dir2/a must detect and unlink upper/dir2/.wh.a.
	fd, err := env.vfsObj.OpenAt(env.ctx, env.creds, env.pop("dir2/a"), &vfs.OpenOptions{
		Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
		Mode:  0o644,
	})
	if err != nil {
		t.Fatalf("OpenAt(O_CREAT, dir2/a): %v", err)
	}
	fd.DecRef(env.ctx)

	upperRoot := vfs.MakeVirtualDentry(env.innerMountOf(env.upper), env.innerMountOf(env.upper).Root())
	if _, err := env.vfsObj.StatAt(env.ctx, env.creds, &vfs.PathOperation{
		Root:  upperRoot,
		Start: upperRoot,
		Path:  fspath.Parse("dir2/.wh.a"),
	}, &vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("upper dir2/.wh.a still exists after recreating dir2/a: err=%v, want ENOENT", err)
	}
}

func TestOCIWhiteoutLowerDirLazyCacheAndWhiteoutAccuracy(t *testing.T) {
	const numLowers = 6
	env := newOverlayTestEnv(t, numLowers, 256, func(env *overlayTestEnv) {
		for _, m := range env.lowers {
			env.mkdirInLayer(m, "lib", 0o755)
		}
		// Layer 2 whites out "gone" which exists in layer 5; layer 5 also has "present".
		env.createFileInLayer(env.lowers[2], "lib/.wh.gone")
		env.createFileInLayer(env.lowers[2], "lib/.wh..wh..opq")
		env.createFileInLayer(env.lowers[5], "lib/gone")
		env.createFileInLayer(env.lowers[5], "lib/present")
	}, nil)

	if _, err := env.stat("lib"); err != nil {
		t.Fatalf("stat(lib): %v", err)
	}
	env.resetCounters()

	// Misses 1..(threshold-1) must NOT open lower directories yet (cold-dir protection).
	for i := 0; i < lowerWhiteoutScanThreshold-1; i++ {
		if _, err := env.stat(fmt.Sprintf("lib/miss-%d", i)); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Fatalf("miss %d err = %v, want ENOENT", i, err)
		}
	}
	for layer := 0; layer < numLowers-1; layer++ {
		if got := env.lowerCs[layer].opens.Load(); got != 0 {
			t.Fatalf("lower[%d] opened prematurely before threshold: opens=%d", layer, got)
		}
		if got := env.lowerCs[layer].whiteoutStats.Load(); got != lowerWhiteoutScanThreshold-1 {
			t.Fatalf("lower[%d] whiteoutStats = %d, want %d", layer, got, lowerWhiteoutScanThreshold-1)
		}
	}
	if got := env.lowerCs[numLowers-1].whiteoutStats.Load(); got != 0 {
		t.Fatalf("bottom-most lower whiteoutStats = %d, want 0", got)
	}

	// Miss #threshold triggers exactly one scan (OpenAt) per non-bottom lower layer.
	if _, err := env.stat("lib/miss-trigger"); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("trigger miss err = %v, want ENOENT", err)
	}
	for layer := 0; layer < numLowers-1; layer++ {
		if got := env.lowerCs[layer].opens.Load(); got != 1 {
			t.Fatalf("lower[%d] opens after threshold = %d, want 1", layer, got)
		}
	}
	if got := env.lowerCs[numLowers-1].opens.Load(); got != 0 {
		t.Fatalf("bottom-most lower should never be scanned: opens=%d", got)
	}

	// Subsequent 50 misses must issue ZERO whiteout StatAt calls and ZERO extra opens.
	env.resetCounters()
	for i := 0; i < 50; i++ {
		if _, err := env.stat(fmt.Sprintf("lib/post-%d", i)); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Fatalf("post miss %d err = %v, want ENOENT", i, err)
		}
	}
	for layer := 0; layer < numLowers; layer++ {
		if got := env.lowerCs[layer].whiteoutStats.Load(); got != 0 {
			t.Fatalf("lower[%d] whiteoutStats after scan = %d, want 0", layer, got)
		}
		if got := env.lowerCs[layer].opens.Load(); got != 0 {
			t.Fatalf("lower[%d] extra opens after scan = %d, want 0", layer, got)
		}
	}

	// Whiteout accuracy from cache: "gone" must stay hidden (ENOENT) and stop
	// traversal at layer 2 (so layer 5 is never queried for "gone"), while
	// "present" in layer 5 resolves cleanly.
	env.resetCounters()
	if _, err := env.stat("lib/gone"); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("stat(lib/gone) err = %v, want ENOENT", err)
	}
	if got := env.lowerCs[5].getDentries.Load(); got != 0 {
		t.Fatalf("layer 5 queried despite cached whiteout in layer 2: getDentries=%d", got)
	}
	if _, err := env.stat("lib/present"); err != nil {
		t.Fatalf("stat(lib/present): %v", err)
	}
}

func TestOCIWhiteoutPopulatedByGetDirents(t *testing.T) {
	env := newOverlayTestEnv(t, 3, 256, func(env *overlayTestEnv) {
		for _, m := range env.lowers {
			env.mkdirInLayer(m, "etc", 0o755)
		}
		env.createFileInLayer(env.lowers[0], "etc/.wh.secret")
		env.createFileInLayer(env.lowers[2], "etc/secret")
		env.createFileInLayer(env.lowers[2], "etc/visible")
	}, nil)

	dirFD, err := env.vfsObj.OpenAt(env.ctx, env.creds, env.pop("etc"), &vfs.OpenOptions{
		Flags: linux.O_RDONLY | linux.O_DIRECTORY,
	})
	if err != nil {
		t.Fatalf("OpenAt(etc): %v", err)
	}
	var names []string
	if err := dirFD.IterDirents(env.ctx, vfs.IterDirentsCallbackFunc(func(d vfs.Dirent) error {
		if d.Name != "." && d.Name != ".." {
			names = append(names, d.Name)
		}
		return nil
	})); err != nil {
		dirFD.DecRef(env.ctx)
		t.Fatalf("IterDirents(etc): %v", err)
	}
	dirFD.DecRef(env.ctx)
	if len(names) != 1 || names[0] != "visible" {
		t.Fatalf("dirents = %v, want [visible]", names)
	}

	// getDirentsLocked already populated lowerWhiteouts for layers 0 and 1, so
	// even the very first misses must perform ZERO whiteout StatAt calls.
	env.resetCounters()
	for i := 0; i < 10; i++ {
		if _, err := env.stat(fmt.Sprintf("etc/nope-%d", i)); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Fatalf("stat(nope-%d) err = %v, want ENOENT", i, err)
		}
	}
	if _, err := env.stat("etc/secret"); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Fatalf("stat(etc/secret) err = %v, want ENOENT", err)
	}
	for i := 0; i < 3; i++ {
		if got := env.lowerCs[i].whiteoutStats.Load(); got != 0 {
			t.Fatalf("lower[%d] whiteoutStats after readdir = %d, want 0", i, got)
		}
		if got := env.lowerCs[i].opens.Load(); got != 0 {
			t.Fatalf("lower[%d] opens after readdir = %d, want 0", i, got)
		}
	}
}

func TestOCIWhiteoutScanFallbackOnUnreadableAndLandlockDir(t *testing.T) {
	t.Run("mode_0111_nonroot_creds", func(t *testing.T) {
		env := newOverlayTestEnv(t, 2, 256, func(env *overlayTestEnv) {
			env.mkdirInLayer(env.lowers[0], "execdir", 0o755)
			env.createFileInLayer(env.lowers[0], "execdir/.wh.hidden")
			env.chmodInLayer(env.lowers[0], "execdir", 0o111)
			env.mkdirInLayer(env.lowers[1], "execdir", 0o755)
			env.createFileInLayer(env.lowers[1], "execdir/hidden")
			env.createFileInLayer(env.lowers[1], "execdir/ok")
		}, func(env *overlayTestEnv) *auth.Credentials {
			return auth.NewUserCredentials(1000, 1000, nil, nil, env.userNS)
		})

		// Exceed scan threshold: OpenAt on mode 0111 lower[0]/execdir fails
		// with EACCES for uid 1000, so overlay must fall back to per-name
		// StatAt without failing lookups and stop retrying OpenAt.
		for i := 0; i < lowerWhiteoutScanThreshold+3; i++ {
			if _, err := env.stat(fmt.Sprintf("execdir/m-%d", i)); !linuxerr.Equals(linuxerr.ENOENT, err) {
				t.Fatalf("miss %d err = %v, want ENOENT", i, err)
			}
		}
		if got := env.lowerCs[0].opens.Load(); got != 1 {
			t.Fatalf("unreadable lower[0] opens = %d, want 1 (cached failure, no retry loop)", got)
		}
		if _, err := env.stat("execdir/hidden"); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Fatalf("stat(execdir/hidden) err = %v, want ENOENT", err)
		}
		if _, err := env.stat("execdir/ok"); err != nil {
			t.Fatalf("stat(execdir/ok): %v", err)
		}
	})

	t.Run("landlock_denies_readdir", func(t *testing.T) {
		var dom *vfs.LandlockDomain
		env := newOverlayTestEnv(t, 2, 256, func(env *overlayTestEnv) {
			env.mkdirInLayer(env.lowers[0], "ldir", 0o755)
			env.createFileInLayer(env.lowers[0], "ldir/.wh.hidden")
			env.mkdirInLayer(env.lowers[1], "ldir", 0o755)
			env.createFileInLayer(env.lowers[1], "ldir/hidden")
			env.createFileInLayer(env.lowers[1], "ldir/ok")
		}, func(env *overlayTestEnv) *auth.Credentials {
			rs := env.vfsObj.NewLandlockRuleset(linux.LANDLOCK_ACCESS_FS_READ_DIR)
			defer rs.Release(env.ctx)
			var err error
			dom, err = vfs.StackLandlockDomain(nil, rs)
			if err != nil {
				t.Fatalf("StackLandlockDomain: %v", err)
			}
			c := env.creds.Fork()
			c.LandlockDomain = dom
			return c
		})
		defer dom.DecRef(env.ctx)

		for i := 0; i < lowerWhiteoutScanThreshold+3; i++ {
			if _, err := env.stat(fmt.Sprintf("ldir/m-%d", i)); !linuxerr.Equals(linuxerr.ENOENT, err) {
				t.Fatalf("miss %d err = %v, want ENOENT", i, err)
			}
		}
		// Landlock check rejected scan before calling OpenAt.
		if got := env.lowerCs[0].opens.Load(); got != 0 {
			t.Fatalf("landlock-restricted lower[0] opens = %d, want 0", got)
		}
		if _, err := env.stat("ldir/hidden"); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Fatalf("stat(ldir/hidden) err = %v, want ENOENT", err)
		}
		if _, err := env.stat("ldir/ok"); err != nil {
			t.Fatalf("stat(ldir/ok): %v", err)
		}
	})
}

func TestDentryCacheClockSecondChance(t *testing.T) {
	t.Run("hot_stat_entry_survives_cold_eviction", func(t *testing.T) {
		env := newOverlayTestEnv(t, 1, 2, func(env *overlayTestEnv) {
			env.createFileInLayer(env.lowers[0], "a")
			env.createFileInLayer(env.lowers[0], "b")
			env.createFileInLayer(env.lowers[0], "c")
		}, nil)

		if _, err := env.stat("a"); err != nil {
			t.Fatalf("stat(a): %v", err)
		}
		if _, err := env.stat("b"); err != nil {
			t.Fatalf("stat(b): %v", err)
		}
		// Hit 'a' again via StatAt (no IncRef/DecRef) to set its referenced bit.
		if _, err := env.stat("a"); err != nil {
			t.Fatalf("stat(a) hit: %v", err)
		}
		// Insert 'c': CLOCK gives 'a' a second chance and evicts cold 'b'.
		if _, err := env.stat("c"); err != nil {
			t.Fatalf("stat(c): %v", err)
		}

		env.resetCounters()
		if _, err := env.stat("a"); err != nil {
			t.Fatalf("stat(a) after eviction: %v", err)
		}
		if _, err := env.stat("c"); err != nil {
			t.Fatalf("stat(c) after eviction: %v", err)
		}
		if got := env.lowerCs[0].getDentries.Load(); got != 0 {
			t.Fatalf("hot 'a' or new 'c' was evicted: lower getDentries = %d, want 0", got)
		}
		// 'b' was evicted, so looking it up again must miss the overlay cache.
		if _, err := env.stat("b"); err != nil {
			t.Fatalf("stat(b) reload: %v", err)
		}
		if got := env.lowerCs[0].getDentries.Load(); got == 0 {
			t.Fatal("expected cold 'b' to be evicted and re-looked up in lower layer")
		}
	})

	t.Run("all_hot_evicts_oldest_and_keeps_newly_inserted", func(t *testing.T) {
		env := newOverlayTestEnv(t, 1, 2, func(env *overlayTestEnv) {
			env.createFileInLayer(env.lowers[0], "a")
			env.createFileInLayer(env.lowers[0], "b")
			env.createFileInLayer(env.lowers[0], "c")
		}, nil)

		// Both 'a' and 'b' are hot (referenced=true).
		for _, name := range []string{"a", "b", "a", "b"} {
			if _, err := env.stat(name); err != nil {
				t.Fatalf("stat(%s): %v", name, err)
			}
		}
		// Stat 'c', then immediately open 'c': 'c' must remain cached because
		// eviction runs before inserting 'c', evicting oldest 'a'.
		if _, err := env.stat("c"); err != nil {
			t.Fatalf("stat(c): %v", err)
		}
		env.resetCounters()
		fd, err := env.vfsObj.OpenAt(env.ctx, env.creds, env.pop("c"), &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(c): %v", err)
		}
		fd.DecRef(env.ctx)
		if got := env.lowerCs[0].getDentries.Load(); got != 0 {
			t.Fatalf("newly inserted 'c' was immediately evicted: lower getDentries = %d, want 0", got)
		}
		if _, err := env.stat("b"); err != nil {
			t.Fatalf("stat(b): %v", err)
		}
		if got := env.lowerCs[0].getDentries.Load(); got != 0 {
			t.Fatalf("'b' should still be cached: lower getDentries = %d, want 0", got)
		}
	})

	t.Run("capacity_one_nested_parent_cascade", func(t *testing.T) {
		env := newOverlayTestEnv(t, 1, 1, func(env *overlayTestEnv) {
			env.mkdirInLayer(env.lowers[0], "d1", 0o755)
			env.mkdirInLayer(env.lowers[0], "d1/d2", 0o755)
			env.createFileInLayer(env.lowers[0], "d1/d2/f1")
			env.createFileInLayer(env.lowers[0], "f2")
		}, nil)

		if _, err := env.stat("d1/d2/f1"); err != nil {
			t.Fatalf("stat(d1/d2/f1): %v", err)
		}
		if _, err := env.stat("d1/d2/f1"); err != nil {
			t.Fatalf("stat(d1/d2/f1) hit: %v", err)
		}
		if _, err := env.stat("f2"); err != nil {
			t.Fatalf("stat(f2): %v", err)
		}
		fs := env.overlay.Filesystem().Impl().(*filesystem)
		fs.renameMu.NestedRLock(fs.renameLockIndex())
		cachedLen := fs.cachedLen
		fs.renameMu.NestedRUnlock(fs.renameLockIndex())
		if cachedLen > 1 {
			t.Fatalf("cachedLen = %d, want <= 1", cachedLen)
		}
	})
}

func TestOverlayOCIConcurrentStress(t *testing.T) {
	env := newOverlayTestEnv(t, 4, 32, func(env *overlayTestEnv) {
		for _, m := range env.lowers {
			env.mkdirInLayer(m, "hot", 0o755)
		}
		env.createFileInLayer(env.lowers[1], "hot/.wh.deleted")
		env.createFileInLayer(env.lowers[3], "hot/deleted")
		for i := 0; i < 64; i++ {
			env.createFileInLayer(env.lowers[3], fmt.Sprintf("hot/f-%d", i))
		}
	}, nil)

	const workers = 8
	const iters = 200
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			wctx := env.newContext()
			for i := 0; i < iters; i++ {
				// Hot files + cold files + negative lookups + whiteout lookups.
				hotName := fmt.Sprintf("hot/f-%d", i%8)
				if _, err := env.statWithCtx(wctx, hotName); err != nil {
					errCh <- fmt.Errorf("worker %d stat(%s): %w", id, hotName, err)
					return
				}
				coldName := fmt.Sprintf("hot/f-%d", (id*17+i)%64)
				if _, err := env.statWithCtx(wctx, coldName); err != nil {
					errCh <- fmt.Errorf("worker %d stat(%s): %w", id, coldName, err)
					return
				}
				missName := fmt.Sprintf("hot/miss-%d-%d", id, i%32)
				if _, err := env.statWithCtx(wctx, missName); !linuxerr.Equals(linuxerr.ENOENT, err) {
					errCh <- fmt.Errorf("worker %d stat(%s) = %v, want ENOENT", id, missName, err)
					return
				}
				if _, err := env.statWithCtx(wctx, "hot/deleted"); !linuxerr.Equals(linuxerr.ENOENT, err) {
					errCh <- fmt.Errorf("worker %d stat(hot/deleted) = %v, want ENOENT", id, err)
					return
				}
				if i%10 == 0 {
					fd, err := env.vfsObj.OpenAt(wctx, env.creds, env.pop(hotName), &vfs.OpenOptions{Flags: linux.O_RDONLY})
					if err != nil {
						errCh <- fmt.Errorf("worker %d open(%s): %w", id, hotName, err)
						return
					}
					fd.DecRef(wctx)
				}
				if i%40 == 0 && id == 0 {
					dyn := fmt.Sprintf("hot/dyn-%d", i)
					fd, err := env.vfsObj.OpenAt(wctx, env.creds, env.pop(dyn), &vfs.OpenOptions{
						Flags: linux.O_RDWR | linux.O_CREAT | linux.O_EXCL,
						Mode:  0o644,
					})
					if err != nil {
						errCh <- fmt.Errorf("worker %d create(%s): %w", id, dyn, err)
						return
					}
					fd.DecRef(wctx)
					if err := env.vfsObj.RenameAt(wctx, env.creds, env.pop(dyn), env.pop(dyn+"-moved"), &vfs.RenameOptions{}); err != nil {
						errCh <- fmt.Errorf("worker %d rename(%s): %w", id, dyn, err)
						return
					}
					if err := env.vfsObj.UnlinkAt(wctx, env.creds, env.pop(dyn+"-moved")); err != nil {
						errCh <- fmt.Errorf("worker %d unlink(%s): %w", id, dyn+"-moved", err)
						return
					}
				}
				if i%50 == 0 && id == 1 {
					_ = env.overlay.Filesystem().Impl().DrainDentryCache(wctx)
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func BenchmarkOverlayOCINegativeLookup(b *testing.B) {
	const numLowers = 10
	env := newOverlayTestEnv(b, numLowers, 4096, func(env *overlayTestEnv) {
		for _, m := range env.lowers {
			env.mkdirInLayer(m, "usr", 0o755)
		}
		env.createFileInLayer(env.lowers[3], "usr/.wh.removed")
		env.createFileInLayer(env.lowers[numLowers-1], "usr/base")
	}, nil)

	if _, err := env.stat("usr"); err != nil {
		b.Fatalf("stat(usr): %v", err)
	}
	// Trigger lower whiteout cache warm-up before steady-state benchmark.
	for i := 0; i < lowerWhiteoutScanThreshold; i++ {
		_, _ = env.stat(fmt.Sprintf("usr/warm-%d", i))
	}

	names := make([]string, 1024)
	for i := range names {
		names[i] = fmt.Sprintf("usr/missing-%d", i)
	}
	env.resetCounters()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = env.stat(names[i&1023])
	}
	b.StopTimer()
	var totalWH int64
	for _, lc := range env.lowerCs {
		totalWH += lc.whiteoutStats.Load()
	}
	b.ReportMetric(float64(totalWH)/float64(b.N), "lower-wh-stats/op")
}

func BenchmarkOverlayDentryCacheHotStatWithColdScan(b *testing.B) {
	const (
		cacheCap = 64
		hotCount = 32
		coldPool = 256
	)
	env := newOverlayTestEnv(b, 6, cacheCap, func(env *overlayTestEnv) {
		for _, m := range env.lowers {
			env.mkdirInLayer(m, "d", 0o755)
		}
		for i := 0; i < hotCount; i++ {
			env.createFileInLayer(env.lowers[5], fmt.Sprintf("d/hot-%d", i))
		}
		for i := 0; i < coldPool; i++ {
			env.createFileInLayer(env.lowers[5], fmt.Sprintf("d/cold-%d", i))
		}
	}, nil)

	hotNames := make([]string, hotCount)
	for i := range hotNames {
		hotNames[i] = fmt.Sprintf("d/hot-%d", i)
		if _, err := env.stat(hotNames[i]); err != nil {
			b.Fatalf("warm hot %d: %v", i, err)
		}
	}
	coldNames := make([]string, coldPool)
	for i := range coldNames {
		coldNames[i] = fmt.Sprintf("d/cold-%d", i)
	}

	env.resetCounters()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// Interleave 4 hot stats with 1 cold scan entry.
		if _, err := env.stat(hotNames[i%hotCount]); err != nil {
			b.Fatal(err)
		}
		if i%4 == 0 {
			if _, err := env.stat(coldNames[(i/4)%coldPool]); err != nil {
				b.Fatal(err)
			}
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(env.lowerCs[5].getDentries.Load())/float64(b.N), "lower-lookups/op")
}

func BenchmarkOverlayDentryCacheParallelStatHit(b *testing.B) {
	env := newOverlayTestEnv(b, 4, 4096, func(env *overlayTestEnv) {
		for _, m := range env.lowers {
			env.mkdirInLayer(m, "d", 0o755)
		}
		for i := 0; i < 64; i++ {
			env.createFileInLayer(env.lowers[3], fmt.Sprintf("d/f-%d", i))
		}
	}, nil)
	names := make([]string, 64)
	for i := range names {
		names[i] = fmt.Sprintf("d/f-%d", i)
		if _, err := env.stat(names[i]); err != nil {
			b.Fatalf("warm %d: %v", i, err)
		}
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		pctx := env.newContext()
		idx := 0
		for pb.Next() {
			if _, err := env.statWithCtx(pctx, names[idx&63]); err != nil {
				b.Fatal(err)
			}
			idx++
		}
	})
}
