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

func (d *CustomDir) hasDynamic() bool {
	if d == nil {
		return false
	}
	if len(d.Dynamic) > 0 || d.DynamicProvider != nil {
		return true
	}
	for _, sub := range d.Dirs {
		if sub.hasDynamic() {
			return true
		}
	}
	return false
}

func (c *CustomSysfs) hasDynamic() bool {
	if c == nil {
		return false
	}
	if c.DevCharProvider != nil {
		return true
	}
	for _, dirs := range []map[string]*CustomDir{c.Devices, c.Class, c.Bus} {
		for _, d := range dirs {
			if d.hasDynamic() {
				return true
			}
		}
	}
	return false
}

// +stateify savable
type dynamicFile struct {
	kernfs.DynamicBytesFile
	gen DynamicContent `state:"nosave"`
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

func (fs *filesystem) newDynamicFile(ctx context.Context, creds *auth.Credentials, mode linux.FileMode, gen DynamicContent) kernfs.Inode {
	f := &dynamicFile{gen: gen}
	f.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), f, mode&linux.PermissionsMask)
	return f
}

// +stateify savable
type dynamicGenFile struct {
	dynamicFile
	parentProvider DynamicDirProvider `state:"nosave"`
	entryGen       uint64
}

// Valid implements kernfs.Inode.Valid.
func (f *dynamicGenFile) Valid(_ context.Context, _ *kernfs.Dentry, name string) bool {
	if f.parentProvider == nil {
		return false
	}
	return f.parentProvider.EntryValid(name, f.entryGen)
}

func (fs *filesystem) newDynamicGenFile(ctx context.Context, creds *auth.Credentials, mode linux.FileMode, ino uint64, gen DynamicContent, parent DynamicDirProvider, entryGen uint64) kernfs.Inode {
	f := &dynamicGenFile{
		dynamicFile:    dynamicFile{gen: gen},
		parentProvider: parent,
		entryGen:       entryGen,
	}
	f.Init(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, ino, &f.dynamicFile, mode&linux.PermissionsMask)
	return f
}

// +stateify savable
type dynamicSymlink struct {
	kernfs.StaticSymlink
	parentProvider DynamicDirProvider `state:"nosave"`
	entryGen       uint64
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

func (fs *filesystem) newDynamicSymlink(ctx context.Context, creds *auth.Credentials, ino uint64, target string, parent DynamicDirProvider, entryGen uint64) kernfs.Inode {
	s := &dynamicSymlink{
		parentProvider: parent,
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
	provider       DynamicDirProvider    `state:"nosave"`
	parentProvider DynamicDirProvider    `state:"nosave"`
	entryGen       uint64
	staticNames    map[string]struct{}
	inodesMu       sync.Mutex            `state:"nosave"`
	inodes         map[string]dynamicIno `state:"nosave"`
}

var _ kernfs.Inode = (*dynamicDir)(nil)

func (fs *filesystem) newDynamicDir(
	ctx context.Context,
	creds *auth.Credentials,
	mode linux.FileMode,
	ino uint64,
	contents map[string]kernfs.Inode,
	provider DynamicDirProvider,
	parentProvider DynamicDirProvider,
	entryGen uint64,
) kernfs.Inode {
	d := &dynamicDir{
		fs:             fs,
		creds:          creds,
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
	if d.parentProvider == nil {
		return true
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
	return d.fs.buildDynamicEntry(ctx, d.creds, d.provider, ent, d.entryIno(ent.Name, ent.Gen)), nil
}

// IterDirents implements kernfs.Inode.IterDirents.
func (d *dynamicDir) IterDirents(ctx context.Context, _ *vfs.Mount, cb vfs.IterDirentsCallback, offset, relOffset int64) (int64, error) {
	if d.provider == nil {
		return offset, nil
	}
	entries := d.provider.List(ctx)
	live := make(map[string]dynamicIno, len(entries))
	d.inodesMu.Lock()
	for _, ent := range entries {
		if _, dup := d.staticNames[ent.Name]; dup {
			continue
		}
		live[ent.Name] = dynamicIno{
			gen: ent.Gen,
			ino: d.entryInoLocked(ent.Name, ent.Gen),
		}
	}
	d.inodes = live
	d.inodesMu.Unlock()

	var dynIdx int64
	for _, ent := range entries {
		di, ok := live[ent.Name]
		if !ok {
			continue
		}
		if dynIdx < relOffset {
			dynIdx++
			continue
		}
		if err := cb.Handle(vfs.Dirent{
			Name:    ent.Name,
			Type:    ent.direntType(),
			Ino:     di.ino,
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

func (fs *filesystem) buildDynamicEntry(ctx context.Context, creds *auth.Credentials, parent DynamicDirProvider, ent DynamicEntry, ino uint64) kernfs.Inode {
	switch ent.Kind {
	case DynamicEntryDir:
		mode := ent.Mode
		if mode == 0 {
			mode = defaultSysDirMode
		}
		return fs.newDynamicDir(ctx, creds, mode, ino, nil, ent.Dir, parent, ent.Gen)
	case DynamicEntrySymlink:
		return fs.newDynamicSymlink(ctx, creds, ino, ent.Target, parent, ent.Gen)
	default:
		mode := ent.Mode
		if mode == 0 {
			mode = defaultSysMode
		}
		return fs.newDynamicGenFile(ctx, creds, mode, ino, ent.Content, parent, ent.Gen)
	}
}

func putInode(ctx context.Context, entries map[string]kernfs.Inode, name string, inode kernfs.Inode) {
	if old, ok := entries[name]; ok {
		old.DecRef(ctx)
	}
	entries[name] = inode
}

func (fs *filesystem) buildCustomDir(ctx context.Context, creds *auth.Credentials, d *CustomDir) kernfs.Inode {
	entries := make(map[string]kernfs.Inode, len(d.Dirs)+len(d.Files)+len(d.Dynamic)+len(d.Symlinks))
	for name, content := range d.Files {
		putInode(ctx, entries, name, fs.newStaticFile(ctx, creds, defaultSysMode, content))
	}
	for name, gen := range d.Dynamic {
		putInode(ctx, entries, name, fs.newDynamicFile(ctx, creds, defaultSysMode, gen))
	}
	for name, target := range d.Symlinks {
		putInode(ctx, entries, name, kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), target))
	}
	for name, sub := range d.Dirs {
		putInode(ctx, entries, name, fs.buildCustomDir(ctx, creds, sub))
	}
	if d.DynamicProvider != nil {
		return fs.newDynamicDir(ctx, creds, defaultSysDirMode, fs.NextIno(), entries, d.DynamicProvider, nil, 0)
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
		putInode(ctx, devicesSub, name, fs.buildCustomDir(ctx, creds, d))
	}
	for name, d := range custom.Class {
		putInode(ctx, classSub, name, fs.buildCustomDir(ctx, creds, d))
	}
	for name, d := range custom.Bus {
		putInode(ctx, busSub, name, fs.buildCustomDir(ctx, creds, d))
	}
	for name, target := range custom.DevChar {
		putInode(ctx, devCharSub, name, kernfs.NewStaticSymlink(ctx, creds, linux.UNNAMED_MAJOR, fs.devMinor, fs.NextIno(), target))
	}
}
