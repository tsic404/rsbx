// Package proto is the wire format shared by the client, daemon and trampoline.
//
// A frame is [u32 BE payload length][u8 type][payload]; every integer inside a
// payload is big endian. Filesystem requests carry an id so one connection can
// serve many concurrent FUSE calls.
package proto

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

const (
	TExec  = 0x01 // client -> daemon: ExecReq opens a session
	TReady = 0x02 // daemon -> client: process started
	TExit  = 0x03 // daemon -> client: i32 exit status, or -(signal) when killed
	TErr   = 0x04 // daemon -> client: UTF-8 message
	TTty   = 0x05 // both ways: raw pty bytes
	TWinch = 0x06 // client -> daemon: u16 rows, u16 cols
	TSig   = 0x07 // client -> daemon: i32 signal

	// TExecLocal is daemon -> client on an exec session connection: the
	// daemon relays a stub's request for a command to run in the client's
	// sandbox. Stdio/status reuse TStdin/TStdout/TStderr/TExit, and the
	// session ends when both directions are drained.
	TExecLocal = 0x08

	// THello is client -> daemon and opens a reverse-exec channel. The daemon
	// answers TReady with the path of the stub socket it published on its own
	// host, then serves that channel until the client disconnects.
	THello = 0x09

	// Reverse-exec frames multiplex every stub the daemon serves over one
	// session connection, so each carries a u32 request id before its payload.
	// TExecLocal is daemon -> client and asks for one command; the rest carry
	// stdio and status for that id in either direction.
	TLocalData   = 0x0A
	TLocalCancel = 0x0B

	TStdin  = 0x10
	TStdout = 0x11
	TStderr = 0x12

	TFxReq  = 0x20
	TFxResp = 0x21

	// TSession is client -> daemon and opens a filesystem connection for one
	// session. Every connection that belongs to the same session carries the
	// same token, so the daemon can answer for the session as a whole instead
	// of for one connection at a time.
	TSession = 0x22
	// TInvalidate is daemon -> client: the session's own command has begun and
	// may change any name the view retained, so the view must stop answering
	// from results it obtained before. The payload carries the epoch the view
	// must adopt; replies stamped with an older epoch are not retainable.
	TInvalidate = 0x23
	// TWatch is client -> daemon on a session filesystem connection: the
	// absolute paths whose remote changes should be reported to this session.
	TWatch = 0x24
	// TWatchEvent is daemon -> client: a watcher invalidation or failure for
	// the session's remote content cache.
	TWatchEvent = 0x25
	// TCap is client -> daemon: the capabilities this client announces on a
	// filesystem connection. TCapAck is the daemon's answer, so both ends have
	// explicitly confirmed a capability before it is used.
	TCap    = 0x26
	TCapAck = 0x27
	// TBatchReq carries several already-admitted remote writes in one frame;
	// TBatchResp returns one result per item, in the same order.
	TBatchReq  = 0x28
	TBatchResp = 0x29
)

const (
	// CapWriteBatch announces support for the C-31 same-session write batch
	// protocol. Any other bit is ignored, so later capabilities can be added
	// without changing how this one is negotiated.
	CapWriteBatch uint32 = 1 << 0
)

// CapPayload builds a TCap or TCapAck payload: a capability bitmask.
func CapPayload(caps uint32) []byte {
	var e Enc
	e.U32(caps)
	return e.B
}

// DecodeCap reads a capability bitmask. A malformed payload confirms nothing.
func DecodeCap(p []byte) (uint32, error) {
	if len(p) != 4 {
		return 0, fmt.Errorf("capability payload must be 4 bytes")
	}
	d := &Dec{B: p}
	return d.U32(), nil
}

// BatchReq is the client -> daemon frame carrying the items of one batch.
type BatchReq struct {
	ID    uint32
	Items []*FxReq
}

// BatchResp is the daemon -> client frame carrying one result per item.
type BatchResp struct {
	ID    uint32
	Items []*FxResp
}

// Encode writes the batch request in a self-delimiting form: each item is a
// length-prefixed FxReq, so a malformed item is rejected without misreading the
// ones after it.
func (b *BatchReq) Encode() []byte {
	var e Enc
	e.U32(b.ID)
	e.U32(uint32(len(b.Items)))
	for _, item := range b.Items {
		encoded := item.Encode()
		e.U32(uint32(len(encoded)))
		e.Raw(encoded)
	}
	return e.B
}

// DecodeBatchReq reads a batch request. The item count is bounded before any
// allocation so a bad frame cannot request an unbounded slice.
func DecodeBatchReq(p []byte) (*BatchReq, error) {
	d := &Dec{B: p}
	b := &BatchReq{ID: d.U32()}
	n := int(d.U32())
	if d.Err != nil {
		return nil, d.Err
	}
	if n < 1 || n > 32 {
		return nil, fmt.Errorf("batch item count %d out of range", n)
	}
	for i := 0; i < n; i++ {
		size := int(d.U32())
		if d.Err != nil {
			return nil, d.Err
		}
		if size <= 0 || size > MaxFrame {
			return nil, fmt.Errorf("batch item %d size %d out of range", i, size)
		}
		raw := d.Raw(size)
		if d.Err != nil {
			return nil, d.Err
		}
		item, err := DecodeFxReq(raw)
		if err != nil {
			return nil, err
		}
		b.Items = append(b.Items, item)
	}
	if d.Err != nil {
		return nil, d.Err
	}
	if d.Off != len(p) {
		return nil, fmt.Errorf("batch request contains trailing bytes")
	}
	return b, nil
}

// Encode writes the batch response as length-prefixed FxResp entries.
func (b *BatchResp) Encode() []byte {
	var e Enc
	e.U32(b.ID)
	e.U32(uint32(len(b.Items)))
	for _, item := range b.Items {
		encoded := item.Encode()
		e.U32(uint32(len(encoded)))
		e.Raw(encoded)
	}
	return e.B
}

// DecodeBatchResp reads a batch response.
func DecodeBatchResp(p []byte) (*BatchResp, error) {
	d := &Dec{B: p}
	b := &BatchResp{ID: d.U32()}
	n := int(d.U32())
	if d.Err != nil {
		return nil, d.Err
	}
	if n < 1 || n > 32 {
		return nil, fmt.Errorf("batch item count %d out of range", n)
	}
	for i := 0; i < n; i++ {
		size := int(d.U32())
		if d.Err != nil {
			return nil, d.Err
		}
		if size <= 0 || size > MaxFrame {
			return nil, fmt.Errorf("batch item %d size %d out of range", i, size)
		}
		raw := d.Raw(size)
		if d.Err != nil {
			return nil, d.Err
		}
		item, err := DecodeFxResp(raw)
		if err != nil {
			return nil, err
		}
		b.Items = append(b.Items, item)
	}
	if d.Err != nil {
		return nil, d.Err
	}
	if d.Off != len(p) {
		return nil, fmt.Errorf("batch response contains trailing bytes")
	}
	return b, nil
}

const (
	// WatchInvalidate carries the names whose remote state changed.
	WatchInvalidate = 0
	// WatchFailure reports that the watcher can no longer observe its targets.
	WatchFailure = 1
)

const (
	// Path operations act on native absolute paths in the daemon's own
	// filesystem. The daemon's / is the remote tree: there is no alternate
	// root and no path translation. Arg carries a path or textual argument.
	FxStat     = 1
	FxList     = 4
	FxReadlink = 5
	FxMkdir    = 6
	FxUnlink   = 7
	FxRename   = 8
	FxTruncate = 9
	FxChmod    = 10
	FxAccess   = 11
	// FxSymlink creates a symbolic link named by Path pointing at Arg. The
	// link text travels as data: it is never resolved as a path here.
	FxSymlink = 14
	// FxLink creates a hard link: Path is the new name, Arg the existing file.
	FxLink = 15
	// FxRmdir removes an empty directory. Unlink must not: a build tool that
	// deletes a directory and one that deletes a file are asking different
	// questions, and answering both with RemoveAll silently destroys data.
	FxRmdir = 16
	// FxUtimes sets access and modification times. Arg is "<atime>,<mtime>" in
	// decimal nanoseconds; a negative field is UTIME_OMIT, which keeps the
	// timestamp that is actually there rather than inventing a current one.
	FxUtimes = 17
	// FxGetlk asks whether a lock would conflict; FxSetlk takes or drops one
	// without waiting; FxSetlkw waits. Handle names the open file and Owner
	// the caller's lock identity. Locks are arbitrated by the kernel on the
	// real file, so a program on the daemon and every client contend for one
	// lock, not one per lock table.
	FxGetlk  = 18
	FxSetlk  = 19
	FxSetlkw = 20

	// Handle operations act on a descriptor the daemon opened. A handle keeps
	// the inode it opened across rename and unlink: reopening the current path
	// would redirect writes to a replacement file or resurrect a name its
	// owner removed.
	FxOpen      = 21 // Path, Flags (Linux O_*), Mode -> KHandle
	FxClose     = 22 // Handle
	FxFstat     = 23 // Handle -> KStat
	FxPread     = 24 // Handle, Offset, Size (<= MaxIO) -> KData
	FxPwrite    = 25 // Handle, Data, Offset -> KOk with Count
	FxFsync     = 26 // Handle (file or directory fd)
	FxFtruncate = 27 // Handle, Offset (new length)
	FxFchmod    = 28 // Handle, Mode (permission bits)
	FxFutimes   = 29 // Handle, Arg "<atime>,<mtime>" ns, negative field = omit
	// FxStatfs reports the capacity of the filesystem hosting Path. It is a
	// path operation rather than a handle one: the view fixes an open
	// handle's source when it opens, then asks that source about the same
	// literal path.
	FxStatfs = 30 // Path -> KStatfs
	// FxHpath asks where an open handle currently points in the daemon's
	// tree. The daemon resolves the descriptor now, so a rename after the
	// original open changes the answer.
	FxHpath = 31 // Handle -> KLink with the current absolute path
)

const (
	// KNone answers a metadata lookup that found nothing. It is never a
	// mutation's success: a failed open, write or close is KErr with Errno.
	KNone = 0
	KDir  = 2
	// KErr is a failure. Errno is the authoritative syscall errno; Err is a
	// detail message for logs, never a value to parse back.
	KErr = 3
	// KStat carries a filled Attr.
	KStat = 4
	// KOk is a successful operation whose payload is Count and optional Lock.
	KOk = 5
	// KLink carries readlink's target in Data.
	KLink = 6
	// KHandle carries an open descriptor in Handle and its Attr.
	KHandle = 7
	// KData carries read bytes in Data, their number in Count.
	KData = 8
	// KStatfs carries the capacity fields of one filesystem.
	KStatfs = 9
)

const (
	SIFDIR = 0o040000
	SIFREG = 0o100000
	SIFLNK = 0o120000

	MaxFrame = 32 << 20
	// MaxIO caps one Pread/Pwrite payload; transfers are chunked below MaxFrame.
	MaxIO = 1 << 20
	// StreamChunkSize bounds one read or frame of streaming data. It is larger
	// than the old 32KiB chunk to amortize frame headers, but still below MaxIO
	// so a single buffered transfer stays within the protocol's I/O cap.
	StreamChunkSize = 256 << 10
)

const smallFSFramePayload = 512

type Frame struct {
	Type    byte
	Payload []byte
}

func WriteFrame(w io.Writer, typ byte, p []byte) error {
	return writeFrameParts(w, typ, p)
}

func ReadFrame(r io.Reader) (Frame, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return Frame{}, err
	}
	n := binary.BigEndian.Uint32(h[:4])
	if n > MaxFrame {
		return Frame{}, fmt.Errorf("frame too large (%d bytes)", n)
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return Frame{}, err
	}
	return Frame{Type: h[4], Payload: p}, nil
}

// FrameReader reads frames from one stream. Its buffered reader coalesces the
// five-byte header with the payload where the buffer has room, and its payload
// buffer is reused between frames. A returned Frame's Payload aliases that
// buffer and is valid only until the next ReadFrame call; a caller that keeps
// the bytes must copy them.
type FrameReader struct {
	r   *bufio.Reader
	buf []byte
}

func NewFrameReader(r io.Reader) *FrameReader {
	return &FrameReader{r: bufio.NewReaderSize(r, 32<<10)}
}

func (fr *FrameReader) ReadFrame() (Frame, error) {
	var h [5]byte
	if _, err := io.ReadFull(fr.r, h[:]); err != nil {
		return Frame{}, err
	}
	n := int(binary.BigEndian.Uint32(h[:4]))
	if n > MaxFrame {
		return Frame{}, fmt.Errorf("frame too large (%d bytes)", n)
	}
	if cap(fr.buf) < n {
		fr.buf = make([]byte, n)
	} else {
		fr.buf = fr.buf[:n]
	}
	if _, err := io.ReadFull(fr.r, fr.buf); err != nil {
		return Frame{}, err
	}
	p := fr.buf
	// Streams carry frames at most MaxIO bytes; do not pin a larger buffer for
	// the rest of the connection when one oversized frame arrives.
	if cap(fr.buf) > MaxIO {
		fr.buf = nil
	}
	return Frame{Type: h[4], Payload: p}, nil
}

type Enc struct{ B []byte }

func (e *Enc) U8(v byte)    { e.B = append(e.B, v) }
func (e *Enc) U16(v uint16) { e.B = append(e.B, byte(v>>8), byte(v)) }
func (e *Enc) U32(v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	e.B = append(e.B, b[:]...)
}
func (e *Enc) U64(v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	e.B = append(e.B, b[:]...)
}
func (e *Enc) I32(v int32)  { e.U32(uint32(v)) }
func (e *Enc) Str(s string) { e.U32(uint32(len(s))); e.B = append(e.B, s...) }
func (e *Enc) Raw(p []byte) { e.B = append(e.B, p...) }

type Dec struct {
	B   []byte
	Off int
	Err error
}

func (d *Dec) need(n int) bool {
	if d.Err != nil {
		return false
	}
	if n < 0 || d.Off+n > len(d.B) {
		d.Err = io.ErrUnexpectedEOF
		return false
	}
	return true
}

func (d *Dec) U8() byte {
	if !d.need(1) {
		return 0
	}
	v := d.B[d.Off]
	d.Off++
	return v
}

func (d *Dec) U16() uint16 {
	if !d.need(2) {
		return 0
	}
	v := binary.BigEndian.Uint16(d.B[d.Off:])
	d.Off += 2
	return v
}

func (d *Dec) U32() uint32 {
	if !d.need(4) {
		return 0
	}
	v := binary.BigEndian.Uint32(d.B[d.Off:])
	d.Off += 4
	return v
}

func (d *Dec) U64() uint64 {
	if !d.need(8) {
		return 0
	}
	v := binary.BigEndian.Uint64(d.B[d.Off:])
	d.Off += 8
	return v
}

func (d *Dec) I32() int32 { return int32(d.U32()) }

func (d *Dec) Str() string {
	n := int(d.U32())
	if !d.need(n) {
		return ""
	}
	s := string(d.B[d.Off : d.Off+n])
	d.Off += n
	return s
}

func (d *Dec) Raw(n int) []byte {
	if !d.need(n) {
		return nil
	}
	b := d.B[d.Off : d.Off+n]
	d.Off += n
	return b
}

// ExecReq asks the daemon to execute Target with an independently supplied argv.
// Target is not inferred from argv[0]: exec callers may choose that string.
type ExecReq struct {
	Target     string
	Argv       []string
	Env        []string
	Dir        string
	TTY        bool
	Rows, Cols uint16
	// Termios is the initiator's terminal mode, captured before any local
	// passthrough setting was applied, in the layout of pty.Encode. It
	// initializes the remote pty of a TTY request; a request that carries none
	// keeps the pty's default mode.
	Termios []byte
	// Session names the session this command belongs to. The daemon runs the
	// command itself, so this is the only way it learns that a command of that
	// session may change names the session's view has retained.
	Session string
}

// execProtocolVersion 3 carries the initiator's terminal mode. Version 2 is
// still decoded so a newer daemon keeps serving an older client, which cannot
// send a mode and therefore keeps the pty default.
const execProtocolVersion = 3

// legacyExecProtocolVersion is what a request without a terminal mode is
// encoded as: a v2 decoder only rejects the version it sees, so pipe requests
// keep working against an older daemon and only TTY requests fail there.
const legacyExecProtocolVersion = 2

func (r *ExecReq) Encode() []byte {
	var e Enc
	version := byte(legacyExecProtocolVersion)
	if len(r.Termios) > 0 {
		version = execProtocolVersion
	}
	e.U8(version)
	if r.TTY {
		e.U8(1)
	} else {
		e.U8(0)
	}
	e.U16(r.Rows)
	e.U16(r.Cols)
	e.Str(r.Dir)
	e.Str(r.Target)
	e.U32(uint32(len(r.Argv)))
	for _, a := range r.Argv {
		e.Str(a)
	}
	e.U32(uint32(len(r.Env)))
	for _, a := range r.Env {
		e.Str(a)
	}
	e.Str(r.Session)
	if version >= execProtocolVersion {
		e.U32(uint32(len(r.Termios)))
		e.Raw(r.Termios)
	}
	return e.B
}

func DecodeExecReq(p []byte) (*ExecReq, error) {
	d := &Dec{B: p}
	version := d.U8()
	if version != 2 && version != execProtocolVersion {
		return nil, fmt.Errorf("unsupported exec protocol version %d", version)
	}
	r := &ExecReq{TTY: d.U8()&1 != 0}
	r.Rows, r.Cols = d.U16(), d.U16()
	r.Dir = d.Str()
	r.Target = d.Str()
	n := int(d.U32())
	for i := 0; i < n && d.Err == nil; i++ {
		r.Argv = append(r.Argv, d.Str())
	}
	n = int(d.U32())
	for i := 0; i < n && d.Err == nil; i++ {
		r.Env = append(r.Env, d.Str())
	}
	r.Session = d.Str()
	if version >= 3 {
		size := int(d.U32())
		// A mode is bounded by its fixed layout; anything larger is a
		// malformed request, not another terminal's richer encoding.
		if d.Err == nil && (size < 0 || size > 64) {
			return nil, fmt.Errorf("terminal mode is %d bytes", size)
		}
		if size > 0 {
			r.Termios = d.Raw(size)
		}
	}
	if d.Err != nil {
		return nil, d.Err
	}
	if r.Target == "" || len(r.Argv) == 0 {
		return nil, fmt.Errorf("exec request requires an executable target and argv")
	}
	if d.Off != len(p) {
		return nil, fmt.Errorf("exec request contains trailing payload bytes")
	}
	return r, nil
}

// Attr mirrors the subset of stat the sandbox needs, in Linux st_mode layout.
type Attr struct {
	Mode  uint32
	Size  uint64
	Mtime int64
	Ino   uint64
	UID   uint32
	GID   uint32
	Nlink uint32
	// Nanosecond precision for all three times; Ctime/Atime are seconds.
	MtimeNsec uint32
	Ctime     int64
	CtimeNsec uint32
	Atime     int64
	AtimeNsec uint32
	// Dev plus Ino give stable identity across mounted filesystems.
	Dev uint64
}

func (a *Attr) encode(e *Enc) {
	e.U32(a.Mode)
	e.U64(a.Size)
	e.U64(uint64(a.Mtime))
	e.U64(a.Ino)
	e.U32(a.UID)
	e.U32(a.GID)
	e.U32(a.Nlink)
	e.U32(a.MtimeNsec)
	e.U64(uint64(a.Ctime))
	e.U32(a.CtimeNsec)
	e.U64(uint64(a.Atime))
	e.U32(a.AtimeNsec)
	e.U64(a.Dev)
}

func decodeAttr(d *Dec) Attr {
	var a Attr
	a.Mode = d.U32()
	a.Size = d.U64()
	a.Mtime = int64(d.U64())
	a.Ino = d.U64()
	a.UID = d.U32()
	a.GID = d.U32()
	a.Nlink = d.U32()
	a.MtimeNsec = d.U32()
	a.Ctime = int64(d.U64())
	a.CtimeNsec = d.U32()
	a.Atime = int64(d.U64())
	a.AtimeNsec = d.U32()
	a.Dev = d.U64()
	return a
}

type DirEntry struct {
	Name string
	Mode uint32
	// Attr carries the child's full attributes when the daemon could read them
	// with the listing. A zero Ino means the entry was listed by type only and
	// the child has to be resolved separately.
	Attr Attr
	// Created marks a child this session established, so the view never
	// answers its resolution from a listing or a retained result.
	Created bool
}

// FxReq is one filesystem operation against the remote tree.
type FxReq struct {
	ID   uint32
	Op   byte
	Path string
	Arg  string
	Data []byte

	Handle uint64 // open descriptor for handle ops
	Offset int64  // Pread/Pwrite position, Ftruncate length
	Size   uint32 // Pread request size, <= MaxIO
	Flags  uint32 // FxOpen Linux O_* flags
	Mode   uint32 // FxOpen/FxFchmod permission bits
	Owner  uint64 // lock owner identity, meaningful across clients
	// LkFlags carries the FUSE LkIn flags for lock ops. Bit 0 (FUSE_LK_FLOCK)
	// marks a flock(2) whole-file lock rather than a POSIX byte-range lock;
	// the two namespaces are independent on Linux and must not be mixed.
	LkFlags uint32
	Lock    *LockInfo
}

func (r *FxReq) Encode() []byte {
	var e Enc
	r.encodePrefix(&e)
	e.Raw(r.Data)
	r.encodeTail(&e)
	return e.B
}

// encodePrefix writes everything that precedes the Data body.
func (r *FxReq) encodePrefix(e *Enc) {
	e.U32(r.ID)
	e.U8(r.Op)
	e.Str(r.Path)
	e.Str(r.Arg)
	e.U32(uint32(len(r.Data)))
}

// encodeTail writes the fields every request carries after its body.
func (r *FxReq) encodeTail(e *Enc) {
	e.U64(r.Handle)
	e.U64(uint64(r.Offset))
	e.U32(r.Size)
	e.U32(r.Flags)
	e.U32(r.Mode)
	e.U64(r.Owner)
	e.U32(r.LkFlags)
	if r.Lock != nil {
		e.U8(1)
		e.U32(r.Lock.Typ)
		e.U64(r.Lock.Start)
		e.U64(r.Lock.End)
		e.U32(r.Lock.Pid)
	} else {
		e.U8(0)
	}
}

func DecodeFxReq(p []byte) (*FxReq, error) {
	d := &Dec{B: p}
	r := &FxReq{ID: d.U32(), Op: d.U8()}
	r.Path = d.Str()
	r.Arg = d.Str()
	r.Data = d.Raw(int(d.U32()))
	r.Handle = d.U64()
	r.Offset = int64(d.U64())
	r.Size = d.U32()
	r.Flags = d.U32()
	r.Mode = d.U32()
	r.Owner = d.U64()
	r.LkFlags = d.U32()
	if d.U8() != 0 {
		r.Lock = &LockInfo{Typ: d.U32(), Start: d.U64(), End: d.U64(), Pid: d.U32()}
	}
	if d.Err != nil {
		return nil, d.Err
	}
	return r, nil
}

type FxResp struct {
	ID   uint32
	Kind byte
	Attr Attr
	Data []byte
	Ents []DirEntry
	Err  string

	Handle uint64 // KHandle, and echoed for handle ops
	Count  uint32 // bytes transferred (KData, KOk)
	Errno  uint32 // numeric errno; non-zero only for failures
	// Created marks a stat or open reply whose path was established by this
	// connection. The daemon is the only side that can answer it: the session
	// also creates names through commands it runs there, which never pass
	// through the view's own callbacks.
	Created bool
	// Epoch is the session's mutation epoch when this reply was produced. A
	// command the session runs on the daemon may change any name, and the
	// daemon announces the new epoch before the command starts; a reply from
	// an older epoch may describe a tree that command has since changed.
	Epoch uint64
	// Volatile marks a reply produced while one of the session's commands is
	// running. The daemon cannot tell which names that command touches, so the
	// view must not retain such an answer at all.
	Volatile bool
	// DirPath, DirDev and DirIno identify the directory a listing describes.
	// The names are relative to DirPath, and (DirDev, DirIno) is the inode the
	// listing was read from: a listing asked for through a descriptor answers
	// for that descriptor, which may live at another name than it was opened
	// under. DirPath is empty when the daemon cannot confirm that the path still
	// names that inode; the view then fills no per-path cache from the reply.
	DirPath string
	DirDev  uint64
	DirIno  uint64
	// Lock reports the conflicting lock for FxGetlk, if any.
	Lock *LockInfo
	// Statfs carries the filesystem capacity fields for KStatfs.
	Statfs Statfs
	// Batched marks a local reply produced by a multi-item write batch. It is
	// never part of the wire format; the view uses it to settle a short write
	// at the bytes the daemon confirmed instead of sending a remainder that
	// could overwrite a later intersecting batch item.
	Batched bool
	// Release, when set, returns Data's backing buffer to whoever owns it. The
	// transport calls it once the frame carrying Data has been written; it is
	// never part of the wire format and a reply the receiver keeps may leave it
	// nil.
	Release func()
}

// LockInfo describes one byte-range lock in FUSE's terms.
type LockInfo struct {
	Typ   uint32 // 0 read, 1 write, 2 unlock
	Start uint64
	End   uint64
	Pid   uint32
}

// Statfs is the subset of Linux statfs(2) a view reports from its source
// filesystem. Field names follow the kernel's, so a caller can map them onto
// fuse.StatfsOut without deciding which block size computes bytes: f_bsize is
// informational and f_frsize is the unit for f_blocks and f_bavail.
type Statfs struct {
	Bsize   uint32
	Frsize  uint32
	Blocks  uint64
	Bfree   uint64
	Bavail  uint64
	Files   uint64
	Ffree   uint64
	Namelen uint32
}

func (s Statfs) encode(e *Enc) {
	e.U32(s.Bsize)
	e.U32(s.Frsize)
	e.U64(s.Blocks)
	e.U64(s.Bfree)
	e.U64(s.Bavail)
	e.U64(s.Files)
	e.U64(s.Ffree)
	e.U32(s.Namelen)
}

func decodeStatfs(d *Dec) Statfs {
	return Statfs{
		Bsize:   d.U32(),
		Frsize:  d.U32(),
		Blocks:  d.U64(),
		Bfree:   d.U64(),
		Bavail:  d.U64(),
		Files:   d.U64(),
		Ffree:   d.U64(),
		Namelen: d.U32(),
	}
}

func (r *FxResp) Encode() []byte {
	var e Enc
	r.encodePrefix(&e)
	if r.Kind == KData {
		e.Raw(r.Data)
	}
	r.encodeTail(&e)
	return e.B
}

// encodePrefix writes everything that precedes the KData payload. Every other
// kind carries its body here, so a reply that is not KData is fully described
// by the prefix.
func (r *FxResp) encodePrefix(e *Enc) {
	e.U32(r.ID)
	e.U8(r.Kind)
	switch r.Kind {
	case KStat, KHandle:
		r.Attr.encode(e)
	case KLink:
		e.Str(string(r.Data))
	case KDir:
		e.U32(uint32(len(r.Ents)))
		for _, it := range r.Ents {
			e.Str(it.Name)
			e.U32(it.Mode)
			it.Attr.encode(e)
			if it.Created {
				e.U8(1)
			} else {
				e.U8(0)
			}
		}
	case KData:
		e.U32(uint32(len(r.Data)))
	case KErr:
		e.Str(r.Err)
	case KStatfs:
		r.Statfs.encode(e)
	case KOk:
		// Count and optional Lock are in the fixed tail below.
	}
}

// encodeTail writes the fields every reply carries after its body.
func (r *FxResp) encodeTail(e *Enc) {
	e.U64(r.Handle)
	e.U32(r.Count)
	e.U32(r.Errno)
	if r.Created {
		e.U8(1)
	} else {
		e.U8(0)
	}
	e.U64(r.Epoch)
	if r.Volatile {
		e.U8(1)
	} else {
		e.U8(0)
	}
	if r.Lock != nil {
		e.U8(1)
		e.U32(r.Lock.Typ)
		e.U64(r.Lock.Start)
		e.U64(r.Lock.End)
		e.U32(r.Lock.Pid)
	} else {
		e.U8(0)
	}
	e.Str(r.DirPath)
	e.U64(r.DirDev)
	e.U64(r.DirIno)
}

// WriteFxResp writes one reply frame. A KData reply's bytes travel from the
// buffer that produced them straight into the frame, so a read is not copied
// into a frame-sized buffer on the way out.
func WriteFxResp(w io.Writer, r *FxResp) error {
	if r.Kind != KData {
		return WriteFrame(w, TFxResp, r.Encode())
	}
	prefix, payload, tail := r.frameParts()
	return writeFrameParts(w, TFxResp, prefix, payload, tail)
}

// frameParts splits a KData reply into the bytes before its payload and the
// fixed tail after it. The payload aliases r.Data.
func (r *FxResp) frameParts() (prefix, payload, tail []byte) {
	var pre Enc
	r.encodePrefix(&pre)
	var suf Enc
	r.encodeTail(&suf)
	return pre.B, r.Data, suf.B
}

// WriteFxReq writes one request frame. A large write body travels from the
// caller's buffer straight into the frame instead of being copied into it.
func WriteFxReq(w io.Writer, r *FxReq) error {
	if len(r.Data) <= smallFSFramePayload {
		return WriteFrame(w, TFxReq, r.Encode())
	}
	var pre Enc
	r.encodePrefix(&pre)
	var suf Enc
	r.encodeTail(&suf)
	return writeFrameParts(w, TFxReq, pre.B, r.Data, suf.B)
}

// writeFrameParts writes one frame whose payload is the concatenation of parts.
// The parts are not joined: a connection that supports gathered writes sends
// them in one syscall, so a body that already exists somewhere else never
// passes through a frame buffer. Small filesystem frames take the one-alloc
// path instead, since a gather would cost more than the copy it saves.
func writeFrameParts(w io.Writer, typ byte, parts ...[]byte) error {
	total := 0
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		total += len(p)
	}
	if total > MaxFrame {
		return fmt.Errorf("frame too large (%d bytes)", total)
	}
	if total <= smallFSFramePayload && (typ == TFxReq || typ == TFxResp) {
		frame := make([]byte, 5, 5+total)
		binary.BigEndian.PutUint32(frame[:4], uint32(total))
		frame[4] = typ
		for _, p := range parts {
			frame = append(frame, p...)
		}
		written, err := w.Write(frame)
		if err == nil && written != len(frame) {
			return io.ErrShortWrite
		}
		return err
	}
	var h [5]byte
	binary.BigEndian.PutUint32(h[:4], uint32(total))
	h[4] = typ
	bufs := make(net.Buffers, 0, len(parts)+1)
	bufs = append(bufs, h[:])
	bufs = append(bufs, parts...)
	n, err := bufs.WriteTo(w)
	if err != nil {
		return err
	}
	if n != int64(5+total) {
		return io.ErrShortWrite
	}
	return nil
}

func DecodeFxResp(p []byte) (*FxResp, error) {
	d := &Dec{B: p}
	r := &FxResp{ID: d.U32(), Kind: d.U8()}
	switch r.Kind {
	case KStat, KHandle:
		r.Attr = decodeAttr(d)
	case KLink:
		r.Data = []byte(d.Str())
	case KDir:
		n := int(d.U32())
		for i := 0; i < n && d.Err == nil; i++ {
			name := d.Str()
			mode := d.U32()
			attr := decodeAttr(d)
			created := d.U8() != 0
			r.Ents = append(r.Ents, DirEntry{Name: name, Mode: mode, Attr: attr, Created: created})
		}
	case KData:
		// The payload aliases the frame buffer the reader just allocated for
		// this one reply, so taking a copy here would double every read's
		// memory traffic for no isolation: the frame is not reused, and
		// nothing downstream writes to the bytes.
		n := int(d.U32())
		r.Data = d.Raw(n)
	case KErr:
		r.Err = d.Str()
	case KStatfs:
		r.Statfs = decodeStatfs(d)
	}
	r.Handle = d.U64()
	r.Count = d.U32()
	r.Errno = d.U32()
	r.Created = d.U8() != 0
	r.Epoch = d.U64()
	r.Volatile = d.U8() != 0
	if d.U8() != 0 {
		r.Lock = &LockInfo{Typ: d.U32(), Start: d.U64(), End: d.U64(), Pid: d.U32()}
	}
	r.DirPath = d.Str()
	r.DirDev = d.U64()
	r.DirIno = d.U64()
	if d.Err != nil {
		return nil, d.Err
	}
	return r, nil
}

// ExitPayload builds the TExit payload.
func ExitPayload(status int) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(int32(status)))
	return b[:]
}

// SessionPayload builds the TSession payload: the session token a connection
// belongs to. The token is an opaque correlation key, never an authorization:
// the daemon serves the same tree with or without it.
func SessionPayload(token string) []byte {
	var e Enc
	e.Str(token)
	return e.B
}

// DecodeSessionPayload reads a TSession payload. An empty or malformed token
// leaves the connection outside any session, which is the pre-existing
// behaviour for a client that does not send one.
func DecodeSessionPayload(p []byte) (string, error) {
	d := &Dec{B: p}
	token := d.Str()
	if d.Err != nil {
		return "", d.Err
	}
	if len(token) > 128 {
		return "", fmt.Errorf("session token is too long")
	}
	if d.Off != len(p) {
		return "", fmt.Errorf("session token contains trailing payload bytes")
	}
	return token, nil
}

// InvalidatePayload builds the TInvalidate payload: the epoch the view adopts
// and the names whose retained answers are no longer usable. An announcement
// without names only moves the epoch, which is what a command start does.
func InvalidatePayload(epoch uint64, names []string) []byte {
	var e Enc
	e.U64(epoch)
	e.U32(uint32(len(names)))
	for _, name := range names {
		e.Str(name)
	}
	return e.B
}

// DecodeInvalidate reads a TInvalidate payload. Exactly eight bytes is an
// epoch-only announcement from a peer that predates the name list.
func DecodeInvalidate(p []byte) (uint64, []string, error) {
	if len(p) == 8 {
		return binary.BigEndian.Uint64(p), nil, nil
	}
	d := &Dec{B: p}
	epoch := d.U64()
	n := int(d.U32())
	var names []string
	for i := 0; i < n && d.Err == nil; i++ {
		names = append(names, d.Str())
	}
	if d.Err != nil {
		return 0, nil, d.Err
	}
	return epoch, names, nil
}

// WatchPayload builds the TWatch payload: the absolute paths (or patterns) a
// session asks the daemon to watch for remote changes.
func WatchPayload(targets []string) []byte {
	var e Enc
	e.U32(uint32(len(targets)))
	for _, target := range targets {
		e.Str(target)
	}
	return e.B
}

// DecodeWatch reads a TWatch payload.
func DecodeWatch(p []byte) ([]string, error) {
	d := &Dec{B: p}
	n := int(d.U32())
	// A count larger than the remaining bytes cannot be a real list; reject it
	// before allocating instead of letting a bad frame request a huge slice.
	if d.Err != nil || n < 0 || n > len(p) {
		if d.Err != nil {
			return nil, d.Err
		}
		return nil, fmt.Errorf("watch target count out of range")
	}
	var targets []string
	for i := 0; i < n && d.Err == nil; i++ {
		targets = append(targets, d.Str())
	}
	if d.Err != nil {
		return nil, d.Err
	}
	if d.Off != len(p) {
		return nil, fmt.Errorf("watch payload contains trailing bytes")
	}
	return targets, nil
}

// WatchEventPayload builds the TWatchEvent payload for one watcher delivery.
func WatchEventPayload(kind byte, names []string) []byte {
	var e Enc
	e.U8(kind)
	e.U32(uint32(len(names)))
	for _, name := range names {
		e.Str(name)
	}
	return e.B
}

// DecodeWatchEvent reads a TWatchEvent payload.
func DecodeWatchEvent(p []byte) (byte, []string, error) {
	d := &Dec{B: p}
	kind := d.U8()
	n := int(d.U32())
	if d.Err != nil || n < 0 || n > len(p) {
		if d.Err != nil {
			return 0, nil, d.Err
		}
		return 0, nil, fmt.Errorf("watch event name count out of range")
	}
	var names []string
	for i := 0; i < n && d.Err == nil; i++ {
		names = append(names, d.Str())
	}
	if d.Err != nil {
		return 0, nil, d.Err
	}
	if d.Off != len(p) {
		return 0, nil, fmt.Errorf("watch event payload contains trailing bytes")
	}
	return kind, names, nil
}

func ParseExit(p []byte) int {
	if len(p) < 4 {
		return -1
	}
	return int(int32(binary.BigEndian.Uint32(p)))
}
