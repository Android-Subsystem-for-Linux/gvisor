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

package sys

import (
	"bytes"
	goContext "context"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/kernfs"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// DynamicContent generates a read-only sysfs file's contents on read.
type DynamicContent func(ctx context.Context, buf *bytes.Buffer) error

// DynamicEntryKind identifies the file type of a dynamically synthesized sysfs entry.
type DynamicEntryKind uint8

const (
	// DynamicEntryDir represents a read-only directory backed by a DynamicDirProvider.
	DynamicEntryDir DynamicEntryKind = iota
	// DynamicEntryFile represents a read-only file backed by DynamicContent.
	DynamicEntryFile
	// DynamicEntrySymlink represents a read-only symlink pointing to Target.
	DynamicEntrySymlink
)

// DynamicEntry describes one child returned by a DynamicDirProvider.
type DynamicEntry struct {
	Name    string
	Kind    DynamicEntryKind
	Gen     uint64
	Dir     DynamicDirProvider
	Content DynamicContent
	Target  string
	Mode    linux.FileMode
}

func (e DynamicEntry) direntType() uint8 {
	switch e.Kind {
	case DynamicEntryDir:
		return linux.DT_DIR
	case DynamicEntrySymlink:
		return linux.DT_LNK
	default:
		return linux.DT_REG
	}
}

// DynamicDirProvider serves live read-only children for a sysfs directory.
// Implementations must be safe for concurrent use; List must return entries
// in a deterministic order.
type DynamicDirProvider interface {
	EntryValid(name string, gen uint64) bool
	Lookup(ctx context.Context, name string) (DynamicEntry, bool)
	List(ctx context.Context) []DynamicEntry
}

// CustomDir describes a read-only directory subtree to merge into /sys.
type CustomDir struct {
	Dirs            map[string]*CustomDir
	Files           map[string]string
	Dynamic         map[string]DynamicContent
	Symlinks        map[string]string
	DynamicProvider DynamicDirProvider
}

// CustomSysfs describes additional sysfs subtrees merged into /sys on mount.
type CustomSysfs struct {
	Devices         map[string]*CustomDir
	Class           map[string]*CustomDir
	Bus             map[string]*CustomDir
	DevChar         map[string]string
	DevCharProvider DynamicDirProvider
}

type restoreCustomSysfsKey struct{}

// WithRestoreCustomSysfs associates custom sysfs definitions with ctx so that
// dynamic sysfs files and DynamicDirProvider subtrees can rebind during restore.
func WithRestoreCustomSysfs(ctx context.Context, custom *CustomSysfs) context.Context {
	return context.WithValue(ctx, restoreCustomSysfsKey{}, custom)
}

func restoreCustomSysfsFromContext(ctx goContext.Context) *CustomSysfs {
	if ctx == nil {
		return nil
	}
	custom, _ := ctx.Value(restoreCustomSysfsKey{}).(*CustomSysfs)
	return custom
}

func restoreContext(ctx goContext.Context) context.Context {
	if gctx, ok := ctx.(context.Context); ok {
		return gctx
	}
	return context.Background()
}

func joinCustomPath(base []string, elem string) []string {
	p := make([]string, len(base)+1)
	copy(p, base)
	p[len(base)] = elem
	return p
}

func (c *CustomSysfs) lookupCustomDir(customPath []string) *CustomDir {
	if c == nil || len(customPath) < 2 {
		return nil
	}
	var root map[string]*CustomDir
	switch customPath[0] {
	case "devices":
		root = c.Devices
	case "class":
		root = c.Class
	case "bus":
		root = c.Bus
	default:
		return nil
	}
	cur := root[customPath[1]]
	for _, elem := range customPath[2:] {
		if cur == nil {
			return nil
		}
		cur = cur.Dirs[elem]
	}
	return cur
}

func (c *CustomSysfs) lookupDirProvider(customPath []string) (DynamicDirProvider, bool) {
	if c == nil || len(customPath) < 2 {
		return nil, false
	}
	if len(customPath) == 2 && customPath[0] == "dev" && customPath[1] == "char" {
		if c.DevCharProvider == nil {
			return nil, false
		}
		return c.DevCharProvider, true
	}
	d := c.lookupCustomDir(customPath)
	if d == nil || d.DynamicProvider == nil {
		return nil, false
	}
	return d.DynamicProvider, true
}

func (c *CustomSysfs) lookupDynamicContent(customPath []string) (DynamicContent, bool) {
	if c == nil || len(customPath) < 3 {
		return nil, false
	}
	d := c.lookupCustomDir(customPath[:len(customPath)-1])
	if d == nil {
		return nil, false
	}
	gen := d.Dynamic[customPath[len(customPath)-1]]
	if gen == nil {
		return nil, false
	}
	return gen, true
}

// +stateify savable
type dynamicFile struct {
	kernfs.DynamicBytesFile
	customPath []string
	gen        DynamicContent `state:"nosave"`
}

func (f *dynamicFile) afterLoad(ctx goContext.Context) {
	if len(f.customPath) == 0 {
		return
	}
	if custom := restoreCustomSysfsFromContext(ctx); custom != nil {
		f.gen, _ = custom.lookupDynamicContent(f.customPath)
	}
}

// Generate implements vfs.DynamicBytesSource.Generate.
func (f *dynamicFile) Generate(ctx context.Context, buf *bytes.Buffer) error {
	if f.gen == nil {
		return linuxerr.ENODEV
	}
	return f.gen(ctx, buf)
}

// StatFS implements kernfs.Inode.StatFS.
func (*dynamicFile) StatFS(context.Context, *vfs.Filesystem) (linux.Statfs, error) {
	return vfs.GenericStatFS(linux.SYSFS_MAGIC), nil
}

func (fs *filesystem) newDynamicFile(ctx context.Context, creds *auth.Credentials, mode linux.FileMode, gen DynamicContent, customPath []string) *dynamicFile {
	f := &dynamicFile{
		customPath: customPath,
		gen:        gen,
	}
	f.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), f, mode&linux.PermissionsMask)
	return f
}

// +stateify savable
type dynamicGenFile struct {
	dynamicFile
	parentDir      *dynamicDir        `state:".(*dynamicDir)"`
	parentProvider DynamicDirProvider `state:"nosave"`
	entryName      string
	entryGen       uint64
}

func (f *dynamicGenFile) saveParentDir() *dynamicDir {
	if f.parentProvider == nil || !f.parentProvider.EntryValid(f.entryName, f.entryGen) {
		return nil
	}
	return f.parentDir
}

func (f *dynamicGenFile) loadParentDir(_ goContext.Context, dir *dynamicDir) {
	f.parentDir = dir
}

func (f *dynamicGenFile) afterLoad(ctx goContext.Context) {
	if f.parentDir == nil {
		return
	}
	custom := restoreCustomSysfsFromContext(ctx)
	if custom == nil {
		f.parentDir = nil
		return
	}
	gctx := restoreContext(ctx)
	f.parentDir.rebind(gctx, custom)
	if f.parentDir.provider == nil {
		f.parentDir = nil
		return
	}
	ent, ok := f.parentDir.provider.Lookup(gctx, f.entryName)
	if !ok || ent.Kind != DynamicEntryFile {
		f.parentDir = nil
		return
	}
	f.parentProvider = f.parentDir.provider
	f.entryGen = ent.Gen
	f.gen = ent.Content
	f.parentDir.recordRestoredIno(f.entryName, ent.Gen, f.Ino())
}

// Valid implements kernfs.Inode.Valid.
func (f *dynamicGenFile) Valid(_ context.Context, _ *kernfs.Dentry, name string) bool {
	if f.parentProvider == nil {
		return false
	}
	return f.parentProvider.EntryValid(name, f.entryGen)
}

func (fs *filesystem) newDynamicGenFile(ctx context.Context, creds *auth.Credentials, mode linux.FileMode, ino uint64, gen DynamicContent, parentDir *dynamicDir, entryName string, entryGen uint64) kernfs.Inode {
	f := &dynamicGenFile{
		dynamicFile:    dynamicFile{gen: gen},
		parentDir:      parentDir,
		parentProvider: parentDir.provider,
		entryName:      entryName,
		entryGen:       entryGen,
	}
	f.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, ino, f, mode&linux.PermissionsMask)
	return f
}

// +stateify savable
type dynamicSymlink struct {
	kernfs.StaticSymlink
	parentDir      *dynamicDir        `state:".(*dynamicDir)"`
	parentProvider DynamicDirProvider `state:"nosave"`
	entryName      string
	entryGen       uint64
}

func (s *dynamicSymlink) saveParentDir() *dynamicDir {
	if s.parentProvider == nil || !s.parentProvider.EntryValid(s.entryName, s.entryGen) {
		return nil
	}
	return s.parentDir
}

func (s *dynamicSymlink) loadParentDir(_ goContext.Context, dir *dynamicDir) {
	s.parentDir = dir
}

func (s *dynamicSymlink) afterLoad(ctx goContext.Context) {
	if s.parentDir == nil {
		return
	}
	custom := restoreCustomSysfsFromContext(ctx)
	if custom == nil {
		s.parentDir = nil
		return
	}
	gctx := restoreContext(ctx)
	s.parentDir.rebind(gctx, custom)
	if s.parentDir.provider == nil {
		s.parentDir = nil
		return
	}
	ent, ok := s.parentDir.provider.Lookup(gctx, s.entryName)
	if !ok || ent.Kind != DynamicEntrySymlink {
		s.parentDir = nil
		return
	}
	target, err := s.Readlink(gctx, nil)
	if err != nil || ent.Target != target {
		s.parentDir = nil
		return
	}
	s.parentProvider = s.parentDir.provider
	s.entryGen = ent.Gen
	s.parentDir.recordRestoredIno(s.entryName, ent.Gen, s.Ino())
}

// Valid implements kernfs.Inode.Valid.
func (s *dynamicSymlink) Valid(_ context.Context, _ *kernfs.Dentry, name string) bool {
	if s.parentProvider == nil {
		return false
	}
	return s.parentProvider.EntryValid(name, s.entryGen)
}

// StatFS implements kernfs.Inode.StatFS.
func (*dynamicSymlink) StatFS(context.Context, *vfs.Filesystem) (linux.Statfs, error) {
	return vfs.GenericStatFS(linux.SYSFS_MAGIC), nil
}

func (fs *filesystem) newDynamicSymlink(ctx context.Context, creds *auth.Credentials, ino uint64, target string, parentDir *dynamicDir, entryName string, entryGen uint64) kernfs.Inode {
	s := &dynamicSymlink{
		parentDir:      parentDir,
		parentProvider: parentDir.provider,
		entryName:      entryName,
		entryGen:       entryGen,
	}
	s.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, ino, target)
	return s
}

type dynamicIno struct {
	gen uint64
	ino uint64
}

// +stateify savable
type dynamicDir struct {
	dir
	fs             *filesystem
	creds          *auth.Credentials
	customPath     []string
	parentDir      *dynamicDir `state:".(*dynamicDir)"`
	entryName      string
	provider       DynamicDirProvider `state:"nosave"`
	parentProvider DynamicDirProvider `state:"nosave"`
	rebound        bool               `state:"nosave"`
	entryGen       uint64
	staticNames    map[string]struct{}
	inodesMu       sync.Mutex            `state:"nosave"`
	inodes         map[string]dynamicIno `state:"nosave"`
}

var _ kernfs.Inode = (*dynamicDir)(nil)

func (d *dynamicDir) saveParentDir() *dynamicDir {
	if len(d.customPath) == 0 && (d.parentProvider == nil || !d.parentProvider.EntryValid(d.entryName, d.entryGen)) {
		return nil
	}
	return d.parentDir
}

func (d *dynamicDir) loadParentDir(_ goContext.Context, dir *dynamicDir) {
	d.parentDir = dir
}

func (d *dynamicDir) afterLoad(ctx goContext.Context) {
	d.rebind(restoreContext(ctx), restoreCustomSysfsFromContext(ctx))
}

func (d *dynamicDir) rebind(ctx context.Context, custom *CustomSysfs) {
	if d.rebound {
		return
	}
	d.rebound = true
	if custom == nil {
		if len(d.customPath) == 0 {
			d.parentDir = nil
		}
		return
	}
	if len(d.customPath) > 0 {
		d.provider, _ = custom.lookupDirProvider(d.customPath)
		return
	}
	if d.parentDir == nil {
		return
	}
	d.parentDir.rebind(ctx, custom)
	if d.parentDir.provider == nil {
		d.parentDir = nil
		return
	}
	ent, ok := d.parentDir.provider.Lookup(ctx, d.entryName)
	if !ok || ent.Kind != DynamicEntryDir {
		d.parentDir = nil
		return
	}
	d.parentProvider = d.parentDir.provider
	d.entryGen = ent.Gen
	d.provider = ent.Dir
	d.parentDir.recordRestoredIno(d.entryName, ent.Gen, d.Ino())
}

func (d *dynamicDir) recordRestoredIno(name string, gen, ino uint64) {
	d.inodesMu.Lock()
	defer d.inodesMu.Unlock()
	if d.inodes == nil {
		d.inodes = make(map[string]dynamicIno)
	}
	d.inodes[name] = dynamicIno{gen: gen, ino: ino}
}

func (fs *filesystem) newDynamicDir(
	ctx context.Context,
	creds *auth.Credentials,
	mode linux.FileMode,
	ino uint64,
	contents map[string]kernfs.Inode,
	provider DynamicDirProvider,
	parentDir *dynamicDir,
	entryName string,
	entryGen uint64,
	customPath []string,
) *dynamicDir {
	var parentProvider DynamicDirProvider
	if parentDir != nil {
		parentProvider = parentDir.provider
	}
	d := &dynamicDir{
		fs:             fs,
		creds:          creds,
		customPath:     customPath,
		parentDir:      parentDir,
		entryName:      entryName,
		provider:       provider,
		parentProvider: parentProvider,
		entryGen:       entryGen,
	}
	if len(contents) > 0 {
		d.staticNames = make(map[string]struct{}, len(contents))
		for name := range contents {
			d.staticNames[name] = struct{}{}
		}
	}
	d.InodeAttrs.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, ino, linux.ModeDirectory|(mode&linux.PermissionsMask))
	d.OrderedChildren.Init(kernfs.OrderedChildrenOptions{})
	d.InitRefs()
	d.IncLinks(d.OrderedChildren.Populate(contents))
	return d
}

func (d *dynamicDir) entryIno(name string, gen uint64) uint64 {
	d.inodesMu.Lock()
	defer d.inodesMu.Unlock()
	return d.entryInoLocked(name, gen)
}

func (d *dynamicDir) entryInoLocked(name string, gen uint64) uint64 {
	if d.inodes == nil {
		d.inodes = make(map[string]dynamicIno)
	}
	if cur, ok := d.inodes[name]; ok && cur.gen == gen {
		return cur.ino
	}
	ino := d.fs.NextIno()
	d.inodes[name] = dynamicIno{gen: gen, ino: ino}
	return ino
}

// Valid implements kernfs.Inode.Valid.
func (d *dynamicDir) Valid(_ context.Context, _ *kernfs.Dentry, name string) bool {
	if len(d.customPath) > 0 {
		return true
	}
	if d.parentProvider == nil {
		return false
	}
	return d.parentProvider.EntryValid(name, d.entryGen)
}

// Open implements kernfs.Inode.Open.
func (d *dynamicDir) Open(ctx context.Context, rp *vfs.ResolvingPath, kd *kernfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	opts.Flags &= linux.O_ACCMODE | linux.O_CREAT | linux.O_EXCL | linux.O_TRUNC |
		linux.O_DIRECTORY | linux.O_NOFOLLOW | linux.O_NONBLOCK | linux.O_NOCTTY
	fd, err := kernfs.NewGenericDirectoryFD(rp.Mount(), kd, rp.Credentials(), &d.OrderedChildren, &d.locks, &opts, kernfs.GenericDirectoryFDOptions{
		SeekEnd: kernfs.SeekEndZero,
	})
	if err != nil {
		return nil, err
	}
	return fd.VFSFileDescription(), nil
}

// Lookup implements kernfs.Inode.Lookup.
func (d *dynamicDir) Lookup(ctx context.Context, name string) (kernfs.Inode, error) {
	if inode, err := d.OrderedChildren.Lookup(ctx, name); err == nil {
		return inode, nil
	}
	if d.provider == nil {
		return nil, linuxerr.ENOENT
	}
	ent, ok := d.provider.Lookup(ctx, name)
	if !ok {
		return nil, linuxerr.ENOENT
	}
	return d.fs.buildDynamicEntry(ctx, d.creds, d, ent, d.entryIno(ent.Name, ent.Gen)), nil
}

// IterDirents implements kernfs.Inode.IterDirents.
func (d *dynamicDir) IterDirents(ctx context.Context, _ *vfs.Mount, cb vfs.IterDirentsCallback, offset, relOffset int64) (int64, error) {
	if d.provider == nil {
		return offset, nil
	}
	entries := d.provider.List(ctx)
	type visibleEntry struct {
		ent DynamicEntry
		ino uint64
	}
	visible := make([]visibleEntry, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	var stale map[string]dynamicIno

	d.inodesMu.Lock()
	for _, ent := range entries {
		if _, dup := d.staticNames[ent.Name]; dup {
			continue
		}
		if _, dup := seen[ent.Name]; dup {
			continue
		}
		seen[ent.Name] = struct{}{}
		visible = append(visible, visibleEntry{
			ent: ent,
			ino: d.entryInoLocked(ent.Name, ent.Gen),
		})
	}
	for name, cur := range d.inodes {
		if _, ok := seen[name]; !ok {
			if stale == nil {
				stale = make(map[string]dynamicIno)
			}
			stale[name] = cur
		}
	}
	d.inodesMu.Unlock()

	if len(stale) > 0 {
		type staleEntry struct {
			name string
			cur  dynamicIno
		}
		var drop []staleEntry
		for name, cur := range stale {
			if !d.provider.EntryValid(name, cur.gen) {
				drop = append(drop, staleEntry{name: name, cur: cur})
			}
		}
		if len(drop) > 0 {
			d.inodesMu.Lock()
			for _, item := range drop {
				if cur, ok := d.inodes[item.name]; ok && cur == item.cur {
					delete(d.inodes, item.name)
				}
			}
			d.inodesMu.Unlock()
		}
	}

	var dynIdx int64
	for _, item := range visible {
		if dynIdx < relOffset {
			dynIdx++
			continue
		}
		if err := cb.Handle(vfs.Dirent{
			Name:    item.ent.Name,
			Type:    item.ent.direntType(),
			Ino:     item.ino,
			NextOff: offset + 1,
		}); err != nil {
			return offset, err
		}
		offset++
		dynIdx++
	}
	return offset, nil
}

// HasChildren implements kernfs.Inode.HasChildren.
func (d *dynamicDir) HasChildren() bool {
	if d.OrderedChildren.HasChildren() {
		return true
	}
	if d.provider == nil {
		return false
	}
	return len(d.provider.List(context.Background())) > 0
}

// Stat implements kernfs.Inode.Stat.
func (d *dynamicDir) Stat(ctx context.Context, fs *vfs.Filesystem, opts vfs.StatOptions) (linux.Statx, error) {
	stat, err := d.dir.Stat(ctx, fs, opts)
	if err != nil {
		return stat, err
	}
	if d.provider != nil && opts.Mask&linux.STATX_NLINK != 0 {
		for _, ent := range d.provider.List(ctx) {
			if ent.Kind != DynamicEntryDir {
				continue
			}
			if _, dup := d.staticNames[ent.Name]; !dup {
				stat.Nlink++
			}
		}
	}
	return stat, nil
}

func (fs *filesystem) buildDynamicEntry(ctx context.Context, creds *auth.Credentials, parentDir *dynamicDir, ent DynamicEntry, ino uint64) kernfs.Inode {
	switch ent.Kind {
	case DynamicEntryDir:
		mode := ent.Mode
		if mode == 0 {
			mode = defaultSysDirMode
		}
		return fs.newDynamicDir(ctx, creds, mode, ino, nil, ent.Dir, parentDir, ent.Name, ent.Gen, nil)
	case DynamicEntrySymlink:
		return fs.newDynamicSymlink(ctx, creds, ino, ent.Target, parentDir, ent.Name, ent.Gen)
	default:
		mode := ent.Mode
		if mode == 0 {
			mode = defaultSysMode
		}
		return fs.newDynamicGenFile(ctx, creds, mode, ino, ent.Content, parentDir, ent.Name, ent.Gen)
	}
}

func putInode(ctx context.Context, entries map[string]kernfs.Inode, name string, inode kernfs.Inode) {
	if old, ok := entries[name]; ok {
		old.DecRef(ctx)
	}
	entries[name] = inode
}

func (fs *filesystem) buildCustomDir(ctx context.Context, creds *auth.Credentials, d *CustomDir, dirPath []string) kernfs.Inode {
	entries := make(map[string]kernfs.Inode, len(d.Dirs)+len(d.Files)+len(d.Dynamic)+len(d.Symlinks))
	for name, content := range d.Files {
		putInode(ctx, entries, name, fs.newStaticFile(ctx, creds, defaultSysMode, content))
	}
	for name, gen := range d.Dynamic {
		if gen == nil {
			continue
		}
		putInode(ctx, entries, name, fs.newDynamicFile(ctx, creds, defaultSysMode, gen, joinCustomPath(dirPath, name)))
	}
	for name, target := range d.Symlinks {
		putInode(ctx, entries, name, kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), target))
	}
	for name, sub := range d.Dirs {
		if sub == nil {
			continue
		}
		putInode(ctx, entries, name, fs.buildCustomDir(ctx, creds, sub, joinCustomPath(dirPath, name)))
	}
	for _, inode := range entries {
		if df, ok := inode.(*dynamicFile); ok {
			fs.customDynFiles = append(fs.customDynFiles, df)
		}
	}
	if d.DynamicProvider != nil {
		dd := fs.newDynamicDir(ctx, creds, defaultSysDirMode, fs.NextIno(), entries, d.DynamicProvider, nil, "", 0, dirPath)
		fs.customDynDirs = append(fs.customDynDirs, dd)
		return dd
	}
	return fs.newDir(ctx, creds, defaultSysDirMode, entries)
}

func (fs *filesystem) applyCustomSysfs(
	ctx context.Context,
	creds *auth.Credentials,
	custom *CustomSysfs,
	devicesSub, classSub, busSub, devCharSub map[string]kernfs.Inode,
) {
	if custom == nil {
		return
	}
	for name, d := range custom.Devices {
		if d == nil {
			continue
		}
		putInode(ctx, devicesSub, name, fs.buildCustomDir(ctx, creds, d, []string{"devices", name}))
	}
	for name, d := range custom.Class {
		if d == nil {
			continue
		}
		putInode(ctx, classSub, name, fs.buildCustomDir(ctx, creds, d, []string{"class", name}))
	}
	for name, d := range custom.Bus {
		if d == nil {
			continue
		}
		putInode(ctx, busSub, name, fs.buildCustomDir(ctx, creds, d, []string{"bus", name}))
	}
	for name, target := range custom.DevChar {
		putInode(ctx, devCharSub, name, kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), target))
	}
}
