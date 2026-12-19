//! Socket facade: a thin, protocol-free shim over the kernel IPC layer.
//!
//! Rynex deliberately keeps TCP/IP **out** of the kernel. netd is a user-space
//! service that owns the virtio-net device, the ARP/IP/TCP/UDP/ICMP stack and
//! the DHCP lease; the kernel has no business re-implementing any of it.
//!
//! But ordinary programs do not know that. busybox `wget`/`nc`/`nslookup` are
//! static musl binaries that reach the network the ordinary way — `socket(2)`,
//! `connect(2)`, `sendto(2)`, `recvfrom(2)`, `close(2)` — which on x86-64 are
//! syscalls 41/42/44/45/3. Without a kernel-side implementation they get
//! -ENOSYS and no program can use the network at all.
//!
//! This module is the seam between those two worlds, and it holds **no
//! protocol state**. A "socket" here is just a slot pairing an fd in the
//! caller's fd table with netd's own socket id. Every operation on that fd is
//! marshalled into one IPC request to netd's proxy, which does the real work
//! and replies with the syscall's return value. The kernel's total
//! contribution is the fd plumbing and the marshalling.
//!
//! The cost is therefore one IPC round trip per syscall (see the module docs
//! in `ipc.rs` for what that costs). That is the price of keeping the stack in
//! user space, and it is paid happily: it buys isolation — a protocol bug in
//! netd cannot corrupt the kernel — and it buys the ability to replace the
//! whole stack without touching the kernel.
//!
//! fd integration mirrors the pipe design exactly: pipes reserve a pseudo
//! inode range at the top of the inode table (`task::PIPE_INODE_BASE`) and
//! `sys_read`/`sys_write`/`sys_close` dispatch on it. Sockets reserve the range
//! immediately below it and are dispatched the same way, so they inherit fd
//! lifetime, `fork` and `dup` for free.

use crate::ipc;
use crate::task;

/// How many sockets a single boot can hold open, kernel-wide.
pub const SOCK_MAX: usize = 8;

/// Pseudo-inode range reserved for sockets, immediately below the pipe range.
///
/// Pipes take `PIPE_INODE_BASE .. MAX_INODES` (two inodes per pipe, one per
/// end); sockets take the `SOCK_MAX` indices just under that, one inode per
/// socket since a socket has no read/write end split.
pub const SOCK_INODE_BASE: usize = task::PIPE_INODE_BASE - SOCK_MAX;

/// Wire opcodes. These are the kernel↔netd ABI and are mirrored in netd; keep
/// the two in step.
const OP_SOCKET: u8 = 1;
const OP_CONNECT: u8 = 2;
const OP_SEND: u8 = 3;
const OP_RECV: u8 = 4;
const OP_CLOSE: u8 = 5;
const OP_SHUTDOWN: u8 = 6;
const OP_BIND: u8 = 7;
const OP_LISTEN: u8 = 8;
const OP_ACCEPT: u8 = 9;
const OP_POLL: u8 = 10;
const OP_RECVFROM: u8 = 11;
const OP_CANCEL: u8 = 12;
const OP_NAME: u8 = 13;
const OP_SETOPT: u8 = 14;
const OP_SOERROR: u8 = 15;

/// Request header, little-endian, packed:
///
/// ```text
///  0  op        u8
///  1  reserved  u8
///  2  flags     u16   (send flags / listen backlog / shutdown how)
///  4  sock_id   u32   (netd's id for this socket; 0 for OP_SOCKET)
///  8  addr      u32   (IPv4, network byte order)
/// 12  port      u16   (host byte order)
/// 14  reserved  u16
/// 16  len       u32   (payload length for OP_SEND; max read for OP_RECV)
/// 20  payload   [u8; len]
/// ```
const REQ_HDR: usize = 20;

/// Reply header:
///
/// ```text
///  0  ret       i64   (the syscall's return value, or -errno)
///  8  payload   [u8; ret]   (OP_RECV data, OP_ACCEPT's new sock id)
/// ```
const REP_HDR: usize = 8;

/// Largest payload we will move in one syscall. Bounded by the MSS so a send
/// never needs segmentation, and comfortably under `IPC_MSG_MAX - REQ_HDR`
/// (4064 - 20 = 4044), which is the real ceiling on how much one IPC message
/// can carry.
pub const MAX_XFER: usize = 1460;
/// recvfrom(2) replies carry an 8-byte peer address before the payload.
const META: usize = 8;
/// High bit of the 16-bit flags word on OP_RECV/OP_RECVFROM: the caller has a
/// SIGALRM handler, so netd should stop parking the read after a short while
/// and answer EINTR. Without it, `ping` would never regain control to send its
/// next request (the alarm handler can only run at a syscall boundary).
const RX_INTR: u16 = 0x8000;
/// Nonblocking recv/recvfrom: return EAGAIN instead of parking when no data.
const RX_DONTWAIT: u16 = 0x4000;
/// Peek: return queued data without consuming it.
const RX_PEEK: u16 = 0x2000;

// ── AF_UNIX local sockets ──────────────────────────────────────────
//
// These never touch netd. A bound name is a kernel-local rendezvous key; a
// connection owns two byte-ring queues so read(2)/write(2) behave like a
// stream socket and can make progress on partial reads/writes.
const AF_UNIX: i32 = 1;
const AF_INET_I32: i32 = 2;
const KIND_INET: u8 = 0;
const KIND_UNIX: u8 = 1;
const KIND_UNIX_LISTEN: u8 = 2;
const KIND_UNIX_CONN: u8 = 3;

const UNIX_NAME_MAX: usize = 48;
const UNIX_ENDPOINTS: usize = 8;
const UNIX_CONNS: usize = 8;
const UNIX_RING: usize = 4096;
const UNIX_NONE: u8 = 0xff;
const ROLE_CLIENT: u8 = 0;
const ROLE_SERVER: u8 = 1;

struct UnixQueue {
    head: usize,
    len: usize,
    buf: [u8; UNIX_RING],
}

impl UnixQueue {
    const fn empty() -> Self {
        UnixQueue {
            head: 0,
            len: 0,
            buf: [0; UNIX_RING],
        }
    }

    fn push(&mut self, data: &[u8]) -> usize {
        let avail = UNIX_RING - self.len;
        let n = core::cmp::min(data.len(), avail);
        for i in 0..n {
            let pos = (self.head + self.len + i) % UNIX_RING;
            self.buf[pos] = data[i];
        }
        self.len += n;
        n
    }

    fn pop(&mut self, out: &mut [u8]) -> usize {
        let n = self.peek(out);
        self.head = (self.head + n) % UNIX_RING;
        self.len -= n;
        n
    }

    fn peek(&self, out: &mut [u8]) -> usize {
        let n = core::cmp::min(out.len(), self.len);
        for i in 0..n {
            out[i] = self.buf[(self.head + i) % UNIX_RING];
        }
        n
    }

    fn readable(&self) -> bool {
        self.len != 0
    }

    fn writable(&self) -> bool {
        self.len < UNIX_RING
    }
}

struct UnixConn {
    used: bool,
    client_slot: usize,
    server_slot: usize,
    pending: bool,
    client_closed: bool,
    server_closed: bool,
    to_server: UnixQueue,
    to_client: UnixQueue,
    /// Wake words for blocking waiters. Addresses are stable (static table).
    wake_server_rx: u32,
    wake_client_rx: u32,
    wake_server_tx: u32,
    wake_client_tx: u32,
}

impl UnixConn {
    const fn empty() -> Self {
        UnixConn {
            used: false,
            client_slot: 0,
            server_slot: 0,
            pending: false,
            client_closed: false,
            server_closed: false,
            to_server: UnixQueue::empty(),
            to_client: UnixQueue::empty(),
            wake_server_rx: 0,
            wake_client_rx: 0,
            wake_server_tx: 0,
            wake_client_tx: 0,
        }
    }

    fn wake_all(&self) {
        unsafe {
            task::futex_wake(&self.wake_server_rx as *const u32, u32::MAX);
            task::futex_wake(&self.wake_client_rx as *const u32, u32::MAX);
            task::futex_wake(&self.wake_server_tx as *const u32, u32::MAX);
            task::futex_wake(&self.wake_client_tx as *const u32, u32::MAX);
        }
    }
}

struct UnixSock {
    kind: u8,
    name: [u8; UNIX_NAME_MAX],
    name_len: usize,
    peer: [u8; UNIX_NAME_MAX],
    peer_len: usize,
    conn: usize,
    role: u8,
    listening: bool,
    backlog: usize,
    pending: [u8; UNIX_CONNS],
    pending_head: usize,
    pending_count: usize,
    wake_accept: u32,
}

impl UnixSock {
    const fn empty() -> Self {
        UnixSock {
            kind: KIND_UNIX,
            name: [0; UNIX_NAME_MAX],
            name_len: 0,
            peer: [0; UNIX_NAME_MAX],
            peer_len: 0,
            conn: UNIX_CONNS,
            role: ROLE_CLIENT,
            listening: false,
            backlog: UNIX_CONNS,
            pending: [0; UNIX_CONNS],
            pending_head: 0,
            pending_count: 0,
            wake_accept: 0,
        }
    }

    fn pending_push(&mut self, id: usize) -> bool {
        if self.pending_count == UNIX_CONNS { return false; }
        let i = (self.pending_head + self.pending_count) % UNIX_CONNS;
        self.pending[i] = id as u8;
        self.pending_count += 1;
        true
    }

    fn pending_pop(&mut self) -> Option<usize> {
        if self.pending_count == 0 { return None; }
        let i = self.pending_head;
        let id = self.pending[i] as usize;
        self.pending_head = (i + 1) % UNIX_CONNS;
        self.pending_count -= 1;
        Some(id)
    }

    fn pending_push_front(&mut self, id: usize) {
        if self.pending_count == UNIX_CONNS { return; }
        self.pending_head = if self.pending_head == 0 {
            UNIX_CONNS - 1
        } else {
            self.pending_head - 1
        };
        self.pending[self.pending_head] = id as u8;
        self.pending_count += 1;
    }
}

struct UnixEndpoint {
    used: bool,
    name: [u8; UNIX_NAME_MAX],
    name_len: usize,
    slot: usize,
    owner: u64,
}

impl UnixEndpoint {
    const fn empty() -> Self {
        UnixEndpoint {
            used: false,
            name: [0; UNIX_NAME_MAX],
            name_len: 0,
            slot: 0,
            owner: 0,
        }
    }
}

static mut UNIX_SOCKS: [UnixSock; SOCK_MAX] = [const { UnixSock::empty() }; SOCK_MAX];
static mut UNIX_CONN_TAB: [UnixConn; UNIX_CONNS] = [const { UnixConn::empty() }; UNIX_CONNS];
static mut UNIX_ENDPOINT_TAB: [UnixEndpoint; UNIX_ENDPOINTS] =
    [const { UnixEndpoint::empty() }; UNIX_ENDPOINTS];

fn unix_sock(idx: usize) -> &'static mut UnixSock {
    unsafe { &mut UNIX_SOCKS[idx] }
}

fn unix_conn(idx: usize) -> &'static mut UnixConn {
    unsafe { &mut UNIX_CONN_TAB[idx] }
}

fn same_name(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a == b
}

fn unix_endpoint_find(name: &[u8]) -> Option<usize> {
    unsafe {
        (0..UNIX_ENDPOINTS).find(|&i| {
            let e = &UNIX_ENDPOINT_TAB[i];
            e.used && same_name(&e.name[..e.name_len], name)
        })
    }
}

fn unix_endpoint_remove(slot: usize) {
    unsafe {
        for i in 0..UNIX_ENDPOINTS {
            let e = &mut UNIX_ENDPOINT_TAB[i];
            if e.used && e.slot == slot {
                e.used = false;
                e.name_len = 0;
                e.owner = 0;
            }
        }
    }
}

fn unix_wait(addr: *const u32) {
    // Block until a peer wakes us. A short timeout bounds lost-wakeup races
    // between condition check and block; callers always re-check.
    let _ = task::block_on_futex_timeout_ms(addr, 20);
}

#[derive(Clone, Copy)]
struct SockSlot {
    used: bool,
    /// netd's own socket id; the kernel never interprets it. 0 for AF_UNIX.
    netd_id: u32,
    /// How many fd entries reference this slot. A socket is destroyed when
    /// the last one goes away, not at the first close(2): fork and dup2 both
    /// hand out new fd entries pointing at the same slot, and busybox builds
    /// every socket through exactly that pair (`xmove_fd` = dup2 + close of
    /// the original). Without the count, closing the original fd freed the
    /// TCB under the duped fd — the program's subsequent bind(2) came back
    /// EBADF from netd, and every nc-style program died before its first
    /// connection, while wget-style programs (no dup) ran untouched.
    refs: u32,
    /// Dispatch tag: INET goes to netd, UNIX kinds stay in this module.
    kind: u8,
    /// SO_REUSEADDR as observed by getsockopt; netd keeps the authoritative
    /// copy for bind(2) decisions.
    reuse: bool,
    /// Base SOCK_* type, so getsockopt(SO_TYPE) tells the truth (a UDP
    /// socket is not SOCK_STREAM).
    stype: u8,
    /// AF_INET/AF_UNIX, for getsockopt(SO_DOMAIN).
    domain: u8,
    /// listen(2) succeeded and no accept/connect has turned this handle into
    /// a connection. getsockopt(SO_ACCEPTCONN) reports it.
    listening: bool,
}

impl SockSlot {
    const fn empty() -> Self {
        SockSlot {
            used: false, netd_id: 0, refs: 0, kind: KIND_INET, reuse: false,
            stype: 1, domain: 2, listening: false,
        }
    }
}

static mut SOCKS: [SockSlot; SOCK_MAX] = [SockSlot::empty(); SOCK_MAX];

/// Resolve a pseudo-inode to a socket slot, mirroring `task::pipe_idx_of`.
pub fn sock_idx_of(inode: usize) -> Option<usize> {
    if inode >= SOCK_INODE_BASE && inode < task::PIPE_INODE_BASE {
        Some(inode - SOCK_INODE_BASE)
    } else {
        None
    }
}

fn slot_of(fd: u32) -> Option<usize> {
    let desc = crate::vfs::fd_to_inode(fd as usize)?;
    let idx = sock_idx_of(desc.inode_idx)?;
    let s = unsafe { &SOCKS[idx] };
    if s.used { Some(idx) } else { None }
}

fn alloc_slot(netd_id: u32, kind: u8, stype: u8, domain: u8) -> Option<usize> {
    let socks = unsafe { &mut SOCKS };
    for (i, s) in socks.iter_mut().enumerate() {
        if !s.used {
            s.used = true;
            s.netd_id = netd_id;
            s.refs = 1;
            s.kind = kind;
            s.reuse = false;
            s.stype = stype;
            s.domain = domain;
            s.listening = false;
            return Some(i);
        }
    }
    None
}

fn free_slot(idx: usize) {
    let s = unsafe { &mut SOCKS[idx] };
    s.used = false;
    s.netd_id = 0;
    s.kind = KIND_INET;
    s.stype = 1;
    s.domain = 2;
    s.listening = false;
}

/// Cache of netd's IPC port. netd may not be up when the first syscall
/// arrives, so a failed lookup is retried on the next call rather than
/// latching a failure forever.
static mut NETD_PORT: u64 = 0;

fn netd_port() -> Option<u64> {
    let cached = unsafe { NETD_PORT };
    if cached != 0 {
        return Some(cached);
    }
    // `ipc_connect` takes a raw slice without a user-range check, so a kernel
    // string literal is fine here.
    let name = b"netsock";
    let id = ipc::ipc_connect(name.as_ptr(), name.len());
    if id < 0 {
        return None;
    }
    unsafe { NETD_PORT = id as u64 };
    Some(id as u64)
}

/// Forget the cached port (netd restarted or vanished).
fn drop_port() {
    unsafe { NETD_PORT = 0 }
}

/// Marshal one request to netd and unpack its reply.
///
/// Returns the reply's `ret` (the syscall's own return value, already
/// negative-on-error), or a negative IPC-layer errno if the round trip itself
/// failed. `out` receives the reply payload after the 8-byte `ret` header.
#[inline(never)]
fn netd_call(
    op: u8,
    sock_id: u32,
    addr: u32,
    port: u16,
    flags: u16,
    payload: &[u8],
    out: &mut [u8],
) -> i64 {
    let port_id = match netd_port() {
        Some(p) => p,
        None => return -task::ENETDOWN,
    };

    let mut req = [0u8; REQ_HDR + MAX_XFER];
    req[0] = op;
    req[1] = 0;
    req[2..4].copy_from_slice(&flags.to_le_bytes());
    req[4..8].copy_from_slice(&sock_id.to_le_bytes());
    req[8..12].copy_from_slice(&addr.to_be_bytes());
    req[12..14].copy_from_slice(&port.to_le_bytes());
    let n = core::cmp::min(payload.len(), MAX_XFER);
    req[16..20].copy_from_slice(&(n as u32).to_le_bytes());
    req[REQ_HDR..REQ_HDR + n].copy_from_slice(&payload[..n]);

    // The reply lands in a scratch buffer so the caller's `out` only sees the
    // payload, never the `ret` header.
    let mut rep = [0u8; REP_HDR + META + MAX_XFER];
    let got = ipc::ipc_call_internal(
        port_id,
        req.as_ptr(),
        REQ_HDR + n,
        rep.as_mut_ptr(),
        rep.len(),
    );

    if got < 0 {
        // The port is stale (netd went away). Drop the cache so the next call
        // rediscovers it instead of failing identically forever.
        drop_port();
        return got;
    }
    if (got as usize) < REP_HDR {
        return -task::EIO;
    }
    let mut ret = [0u8; 8];
    ret.copy_from_slice(&rep[..8]);
    let ret = i64::from_le_bytes(ret);
    if ret > 0 && (got as usize) > REP_HDR {
        // The payload length is what the service actually replied with, not
        // `ret`: OP_ACCEPT answers with a socket id in `ret` and an 8-byte
        // peer address in the payload, so keying the copy off `ret` truncated
        // the sockaddr_in.
        let avail = core::cmp::min(got as usize - REP_HDR, out.len());
        out[..avail].copy_from_slice(&rep[REP_HDR..REP_HDR + avail]);
    }
    ret
}

/// `socket(2)`. Allocates a kernel slot plus an fd. `AF_INET` asks netd for a
/// matching socket id; `AF_UNIX` stays kernel-local and never goes near the
/// NIC stack. Only `SOCK_STREAM` is supported locally: that is the shape
/// ordinary IPC callers use, and it keeps the connection state small.
#[inline(never)]
pub fn sock_socket(domain: i32, ty: i32, proto: i32) -> i64 {
    const AF_INET: i32 = 2;
    const SOCK_STREAM: i32 = 1;
    const SOCK_DGRAM: i32 = 2;
    const SOCK_RAW: i32 = 3;
    // glibc/musl (notably musl's DNS resolver) OR these Linux flags into the
    // socket type. We have no close-on-exec or nonblocking socket state in
    // the facade, so accept them and keep the base type for dispatch.
    const SOCK_NONBLOCK: i32 = 0x800;
    const SOCK_CLOEXEC: i32 = 0x8_0000;
    if (ty & !(0xf | SOCK_NONBLOCK | SOCK_CLOEXEC)) != 0 {
        return -task::EINVAL;
    }
    let base_ty = ty & 0xf;
    if base_ty != SOCK_STREAM && base_ty != SOCK_DGRAM && base_ty != SOCK_RAW {
        return -task::ESOCKTYPE;
    }

    if domain == AF_UNIX {
        if base_ty != SOCK_STREAM {
            return -task::ESOCKTYPE;
        }
        let idx = match alloc_slot(0, KIND_UNIX, SOCK_STREAM as u8, AF_UNIX as u8) {
            Some(i) => i,
            None => return -task::EMFILE,
        };
        unsafe {
            UNIX_SOCKS[idx] = UnixSock::empty();
        }
        let fd_flags = task::FD_SOCK
            | if (ty & SOCK_NONBLOCK) != 0 { 0x800 } else { 0 }
            | if (ty & SOCK_CLOEXEC) != 0 { 0x8_0000 } else { 0 };
        return match crate::vfs::alloc_fd(SOCK_INODE_BASE + idx, fd_flags) {
            Some(fd) => fd as i64,
            None => {
                free_slot(idx);
                -task::EMFILE
            }
        };
    }
    if domain != AF_INET {
        return -task::EAFNOSUPPORT;
    }

    let mut out = [0u8; 0];
    // For OP_SOCKET the addr field carries the protocol (OP_RAW needs it),
    // since a newly created socket has no peer address yet.
    let ret = netd_call(OP_SOCKET, 0, proto as u32, 0, base_ty as u16, &[], &mut out);
    if ret < 0 {
        return ret;
    }
    let netd_id = ret as u32;

    let idx = match alloc_slot(netd_id, KIND_INET, base_ty as u8, AF_INET as u8) {
        Some(i) => i,
        None => {
            // Roll back netd's slot so the two tables cannot drift apart.
            let mut sink = [0u8; 0];
            netd_call(OP_CLOSE, netd_id, 0, 0, 0, &[], &mut sink);
            return -task::EMFILE;
        }
    };

    // O_RDWR | O_NONBLOCK-ish: sockets take a dedicated flag word so poll can
    // tell them apart from files without re-entering the VFS.
    let fd_flags = task::FD_SOCK
        | if (ty & SOCK_NONBLOCK) != 0 { 0x800 } else { 0 }
        | if (ty & SOCK_CLOEXEC) != 0 { 0x8_0000 } else { 0 };
    match crate::vfs::alloc_fd(SOCK_INODE_BASE + idx, fd_flags) {
        Some(fd) => fd as i64,
        None => {
            free_slot(idx);
            let mut sink = [0u8; 0];
            netd_call(OP_CLOSE, netd_id, 0, 0, 0, &[], &mut sink);
            -task::EMFILE
        }
    }
}

// Local-socket helpers. No netd round trip happens in any of these.
fn unix_bind_idx(idx: usize, name: &[u8]) -> i64 {
    if name.len() > UNIX_NAME_MAX {
        return -task::ENAMETOOLONG;
    }
    let u = unix_sock(idx);
    if u.kind != KIND_UNIX || u.name_len != 0 {
        return -task::EINVAL;
    }
    let mut local = [0u8; UNIX_NAME_MAX];
    local[..name.len()].copy_from_slice(name);
    if unix_endpoint_find(&local[..name.len()]).is_some() {
        return -task::EADDRINUSE;
    }
    let eidx = unsafe {
        (0..UNIX_ENDPOINTS).find(|&i| !UNIX_ENDPOINT_TAB[i].used)
    };
    let eidx = match eidx {
        Some(i) => i,
        None => return -task::ENOMEM,
    };
    unsafe {
        let e = &mut UNIX_ENDPOINT_TAB[eidx];
        e.used = true;
        e.name = local;
        e.name_len = name.len();
        e.slot = idx;
        e.owner = task::current_task_id();
    }
    let u = unix_sock(idx);
    u.name = local;
    u.name_len = name.len();
    0
}

fn unix_listen_idx(idx: usize, backlog: u32) -> i64 {
    let u = unix_sock(idx);
    if u.kind != KIND_UNIX || u.name_len == 0 {
        return -task::EINVAL;
    }
    u.kind = KIND_UNIX_LISTEN;
    u.listening = true;
    u.backlog = core::cmp::max(1, core::cmp::min(backlog as usize, UNIX_CONNS));
    0
}

fn unix_connect_idx(idx: usize, name: &[u8]) -> i64 {
    if name.len() > UNIX_NAME_MAX {
        return -task::ENAMETOOLONG;
    }
    if unix_sock(idx).kind != KIND_UNIX {
        return -task::EINVAL;
    }
    let eidx = match unix_endpoint_find(name) {
        Some(i) => i,
        None => return -task::ECONNREFUSED,
    };
    let listener = unsafe { UNIX_ENDPOINT_TAB[eidx].slot };
    let l = unix_sock(listener);
    if !l.listening {
        return -task::ECONNREFUSED;
    }
    if l.pending_count >= l.backlog {
        return -task::ECONNREFUSED;
    }
    let cid = unsafe {
        (0..UNIX_CONNS).find(|&i| !UNIX_CONN_TAB[i].used)
    };
    let cid = match cid {
        Some(i) => i,
        None => return -task::ENOMEM,
    };
    {
        let c = unix_conn(cid);
        c.used = true;
        c.client_slot = idx;
        c.server_slot = 0;
        c.pending = true;
        c.client_closed = false;
        c.server_closed = false;
        c.to_server = UnixQueue::empty();
        c.to_client = UnixQueue::empty();
        c.wake_server_rx = 0;
        c.wake_client_rx = 0;
        c.wake_server_tx = 0;
        c.wake_client_tx = 0;
    }
    if !unix_sock(listener).pending_push(cid) {
        unix_conn(cid).used = false;
        return -task::ECONNREFUSED;
    }
    let peer_name = {
        let l = unix_sock(listener);
        (l.name, l.name_len)
    };
    let u = unix_sock(idx);
    u.kind = KIND_UNIX_CONN;
    u.conn = cid;
    u.role = ROLE_CLIENT;
    u.peer = peer_name.0;
    u.peer_len = peer_name.1;
    task::futex_wake(&unix_sock(listener).wake_accept as *const u32, 1);
    0
}

fn unix_accept_idx(listener: usize, nonblock: bool) -> i64 {
    if unix_sock(listener).kind != KIND_UNIX_LISTEN {
        return -task::EINVAL;
    }
    loop {
        let wake = &unix_sock(listener).wake_accept as *const u32;
        if unix_sock(listener).pending_count != 0 { break; }
        if nonblock { return -task::EAGAIN; }
        unix_wait(wake);
    }
    let nidx = match alloc_slot(0, KIND_UNIX_CONN, 1, 1) {
        Some(i) => i,
        None => return -task::EMFILE,
    };
    let fd = match crate::vfs::alloc_fd(SOCK_INODE_BASE + nidx, task::FD_SOCK) {
        Some(fd) => fd,
        None => {
            free_slot(nidx);
            return -task::EMFILE;
        }
    };
    let cid = match unix_sock(listener).pending_pop() {
        Some(c) => c,
        None => {
            unsafe { UNIX_SOCKS[nidx] = UnixSock::empty(); }
            let _ = crate::vfs::close_fd(fd as usize);
            return -task::EAGAIN;
        }
    };
    let peer_name = {
        let c = unix_conn(cid);
        c.server_slot = nidx;
        c.pending = false;
        let client = unix_sock(c.client_slot);
        (client.name, client.name_len)
    };
    let my_name = {
        let l = unix_sock(listener);
        (l.name, l.name_len)
    };
    let u = unix_sock(nidx);
    u.kind = KIND_UNIX_CONN;
    u.conn = cid;
    u.role = ROLE_SERVER;
    u.name = my_name.0;
    u.name_len = my_name.1;
    u.peer = peer_name.0;
    u.peer_len = peer_name.1;
    fd as i64
}

fn fd_nonblock(fd: u32) -> bool {
    crate::vfs::get_fd_table().map_or(false, |t| {
        (fd as usize) < crate::vfs::MAX_FDS_PER_TASK
            && t[fd as usize].used
            && (t[fd as usize].flags & 0x800) != 0
    })
}

fn unix_send_idx(idx: usize, data: &[u8], _len: usize, nonblock: bool) -> i64 {
    let u = unix_sock(idx);
    if u.kind != KIND_UNIX_CONN || u.conn >= UNIX_CONNS {
        return -task::ENOTCONN;
    }
    let cid = u.conn;
    let role = u.role;
    loop {
        let c = unix_conn(cid);
        let peer_closed = if role == ROLE_CLIENT { c.server_closed } else { c.client_closed };
        if peer_closed { return -task::EPIPE; }
        let room = if role == ROLE_CLIENT {
            c.to_server.writable()
        } else {
            c.to_client.writable()
        };
        if room { break; }
        if nonblock { return -task::EAGAIN; }
        let wake = if role == ROLE_CLIENT {
            &c.wake_client_tx as *const u32
        } else {
            &c.wake_server_tx as *const u32
        };
        unix_wait(wake);
    }
    let c = unix_conn(cid);
    let (q, rx_wake) = if role == ROLE_CLIENT {
        (&mut c.to_server, &c.wake_server_rx as *const u32)
    } else {
        (&mut c.to_client, &c.wake_client_rx as *const u32)
    };
    let n = q.push(data) as i64;
    if n > 0 {
        task::futex_wake(rx_wake, 1);
    }
    n
}

fn unix_recv_idx(idx: usize, out: &mut [u8], nonblock: bool, peek: bool) -> i64 {
    let u = unix_sock(idx);
    if u.kind != KIND_UNIX_CONN || u.conn >= UNIX_CONNS {
        return -task::ENOTCONN;
    }
    let cid = u.conn;
    let role = u.role;
    loop {
        let c = unix_conn(cid);
        let ready = if role == ROLE_CLIENT {
            c.to_client.readable()
        } else {
            c.to_server.readable()
        };
        if ready { break; }
        let peer_closed = if role == ROLE_CLIENT { c.server_closed } else { c.client_closed };
        if peer_closed { return 0; }
        if nonblock { return -task::EAGAIN; }
        let wake = if role == ROLE_CLIENT {
            &c.wake_client_rx as *const u32
        } else {
            &c.wake_server_rx as *const u32
        };
        unix_wait(wake);
    }
    let c = unix_conn(cid);
    let (q, tx_wake) = if role == ROLE_CLIENT {
        (&mut c.to_client, &c.wake_server_tx as *const u32)
    } else {
        (&mut c.to_server, &c.wake_client_tx as *const u32)
    };
    let n = if peek { q.peek(out) } else { q.pop(out) } as i64;
    if n > 0 && !peek {
        task::futex_wake(tx_wake, 1);
    }
    n
}

fn unix_poll_idx(idx: usize, events: i16) -> i64 {
    const POLLIN_BIT: i16 = 0x0001;
    const POLLOUT_BIT: i16 = 0x0004;
    const POLLHUP_BIT: i16 = 0x0010;
    let u = unix_sock(idx);
    match u.kind {
        KIND_UNIX_LISTEN => {
            let mut out = 0i64;
            if events & POLLIN_BIT != 0 && u.pending_count != 0 {
                out |= POLLIN_BIT as i64;
            }
            if events & POLLOUT_BIT != 0 { out |= POLLOUT_BIT as i64; }
            out
        }
        KIND_UNIX_CONN if u.conn < UNIX_CONNS => {
            let c = unix_conn(u.conn);
            let role = u.role;
            let (readable, peer_closed, self_closed) = if role == ROLE_CLIENT {
                (c.to_client.readable() || c.server_closed, c.server_closed, c.client_closed)
            } else {
                (c.to_server.readable() || c.client_closed, c.client_closed, c.server_closed)
            };
            let mut out = 0i64;
            if events & POLLIN_BIT != 0 && readable { out |= POLLIN_BIT as i64; }
            if events & POLLOUT_BIT != 0 { out |= POLLOUT_BIT as i64; }
            // Both directions closed => HUP is visible (Linux reports it even
            // when not requested). Peer close alone is reported as readable
            // EOF; full HUP waits for local shutdown/close state too.
            if peer_closed && self_closed {
                out |= POLLHUP_BIT as i64;
            }
            out
        }
        _ => if events & POLLOUT_BIT != 0 { POLLOUT_BIT as i64 } else { 0 },
    }
}

fn unix_shutdown_idx(idx: usize, how: u32) -> i64 {
    let u = unix_sock(idx);
    if u.kind != KIND_UNIX_CONN || u.conn >= UNIX_CONNS {
        return -task::ENOTCONN;
    }
    let c = unix_conn(u.conn);
    match how {
        0 => { /* SHUT_RD: stop receiving conceptually; keep data path simple. */ }
        1 => { // SHUT_WR
            if u.role == ROLE_CLIENT { c.client_closed = true; } else { c.server_closed = true; }
        }
        2 => { // SHUT_RDWR
            c.client_closed = true;
            c.server_closed = true;
        }
        _ => return -task::EINVAL,
    }
    c.wake_all();
    0
}

fn unix_close_idx(idx: usize) {
    let u = unix_sock(idx);
    match u.kind {
        KIND_UNIX_LISTEN => unix_endpoint_remove(idx),
        KIND_UNIX_CONN if u.conn < UNIX_CONNS => {
            let cid = u.conn;
            {
                let c = unix_conn(cid);
                if u.role == ROLE_CLIENT { c.client_closed = true; } else { c.server_closed = true; }
                c.wake_all();
                if c.client_closed && c.server_closed {
                    c.used = false;
                    c.to_server = UnixQueue::empty();
                    c.to_client = UnixQueue::empty();
                }
            }
        }
        _ => {}
    }
    unsafe {
        UNIX_SOCKS[idx] = UnixSock::empty();
    }
}

/// Drop bound names still owned by a task that exited without close(2).
pub fn cleanup_for_task(id: u64) {
    unsafe {
        for i in 0..UNIX_ENDPOINTS {
            let e = &mut UNIX_ENDPOINT_TAB[i];
            if e.used && e.owner == id { e.used = false; e.name_len = 0; e.owner = 0; }
        }
    }
}

/// Address-family tag used by the syscall layer to fill sockaddr_un vs sockaddr_in.
pub fn sock_family(fd: u32) -> i32 {
    match slot_of(fd) {
        Some(i) => unsafe {
            if SOCKS[i].kind == KIND_INET { AF_INET_I32 } else { AF_UNIX }
        },
        None => -task::EBADF as i32,
    }
}

/// `bind(2)` on a kernel-local Unix address.
pub fn sock_bind_unix(fd: u32, name: &[u8]) -> i64 {
    let idx = match slot_of(fd) { Some(i) => i, None => return -task::EBADF };
    unix_bind_idx(idx, name)
}

/// `connect(2)` on a kernel-local Unix address.
pub fn sock_connect_unix(fd: u32, name: &[u8]) -> i64 {
    let idx = match slot_of(fd) { Some(i) => i, None => return -task::EBADF };
    unix_connect_idx(idx, name)
}

/// `connect(2)` on an IPv4 address. A non-blocking fd makes netd answer
/// `EINPROGRESS` at once; completion is then observed through `poll(2)`
/// writability and `getsockopt(SO_ERROR)`.
pub fn sock_connect(fd: u32, addr: u32, port: u16) -> i64 {
    let idx = match slot_of(fd) {
        Some(i) => i,
        None => return -task::EBADF,
    };
    let netd_id = unsafe { SOCKS[idx].netd_id };
    let mut out = [0u8; 0];
    let flags = if fd_nonblock(fd) { 1 } else { 0 };
    netd_call(OP_CONNECT, netd_id, addr, port, flags, &[], &mut out)
}

/// Remember `SO_REUSEADDR` for `getsockopt`, and forward it to netd so
/// `bind(2)` can reuse a port left in TIME_WAIT.
pub fn sock_set_reuse(fd: u32, on: bool) {
    let idx = match slot_of(fd) { Some(i) => i, None => return };
    unsafe { SOCKS[idx].reuse = on; }
    if unsafe { SOCKS[idx].kind } == KIND_INET {
        let netd_id = unsafe { SOCKS[idx].netd_id };
        let mut out = [0u8; 0];
        let val = if on { 1u32 } else { 0 };
        // flags carries the option name (SO_REUSEADDR == 2, SOL_SOCKET).
        netd_call(OP_SETOPT, netd_id, val, 0, 2, &[], &mut out);
    }
}

/// `SO_TYPE` / `SO_DOMAIN` for a live socket, or `None` when netd/UNIX state
/// no longer knows the fd.
pub fn sock_type_domain(fd: u32) -> Option<(u8, u8)> {
    let i = slot_of(fd)?;
    Some(unsafe { (SOCKS[i].stype, SOCKS[i].domain) })
}

/// Read back the cached `SO_REUSEADDR` value.
pub fn sock_reuse(fd: u32) -> bool {
    match slot_of(fd) {
        Some(i) => unsafe { SOCKS[i].reuse },
        None => false,
    }
}

/// `getsockopt(SOL_SOCKET, SO_ERROR)`: report and clear an asynchronous
/// connect error. Returns a positive errno, or 0 when there is none.
pub fn sock_take_error(fd: u32) -> i64 {
    let idx = match slot_of(fd) {
        Some(i) => i,
        None => return task::EBADF,
    };
    if unsafe { SOCKS[idx].kind } != KIND_INET {
        return 0;
    }
    let netd_id = unsafe { SOCKS[idx].netd_id };
    let mut out = [0u8; 0];
    let r = netd_call(OP_SOERROR, netd_id, 0, 0, 0, &[], &mut out);
    if r > 0 { r } else { 0 }
}

/// `sendto(2)`. `addr == 0` means "the connected peer"; otherwise the address
/// is the datagram/raw destination (netd decides from the socket type).
const MSG_DONTWAIT: u16 = 0x40;
const MSG_PEEK: u16 = 0x02;

pub fn sock_sendto(
    fd: u32,
    buf: *const u8,
    len: usize,
    flags: u16,
    addr: u32,
    port: u16,
) -> i64 {
    if buf.is_null() || len == 0 {
        return 0;
    }
    if !task::user_range_valid(buf as u64, len, false) {
        return -task::EFAULT;
    }
    let idx = match slot_of(fd) {
        Some(i) => i,
        None => return -task::EBADF,
    };
    let data = unsafe { core::slice::from_raw_parts(buf, len) };
    if unsafe { SOCKS[idx].kind } != KIND_INET {
        return unix_send_idx(idx, data, len, fd_nonblock(fd) || (flags & MSG_DONTWAIT) != 0);
    }
    let netd_id = unsafe { SOCKS[idx].netd_id };
    let mut out = [0u8; 0];
    netd_call(OP_SEND, netd_id, addr, port, flags, data, &mut out)
}

/// `send(2)`/`write(2)` on a connected socket.
pub fn sock_send(fd: u32, buf: *const u8, len: usize, flags: u16) -> i64 {
    sock_sendto(fd, buf, len, flags, 0, 0)
}

/// poll(2)/select(2) readiness for a socket fd, answered by one synchronous
/// round trip that netd completes immediately (it only reads TCB fields).
///
/// Why a synchronous query instead of a cached flag: state lives in netd, and
/// data arrival wakes a blocked *reader*, not a poll sleeper — there is no
/// wake-on-data path to a poller today. Compensating: the caller re-scans on
/// a 20ms cadence while a socket fd is in its poll set, so readiness staleness
/// is bounded and a poller gets fresh answers each pass.
///
/// Returns bits matching what the caller asked for, or a negative errno.
/// `-EBADF` means netd does not know the socket (caller maps it to POLLNVAL);
/// facade-less answers (`-ENETDOWN`/`-ESRCH`) map to "not ready" rather than
/// an error, since a program legitimately polls before netd is up.
pub fn poll_readiness(fd: u32, events: i16) -> i64 {
    const R_IN: i64 = 1; // readable: buffered bytes, or EOF is next up
    const R_OUT: i64 = 2; // writable: a connection can take bytes
    const R_ERR: i64 = 4; // pending SO_ERROR (failed non-blocking connect)
    const R_HUP: i64 = 8; // both directions closed
    const POLLIN_BIT: i16 = 0x0001; // keep in step with task::POLLIN
    const POLLOUT_BIT: i16 = 0x0004; // ...and task::POLLOUT
    const POLLERR_BIT: i16 = 0x0008;
    const POLLHUP_BIT: i16 = 0x0010;

    let idx = match slot_of(fd) {
        Some(i) => i,
        None => return -task::EBADF,
    };
    if unsafe { SOCKS[idx].kind } != KIND_INET {
        return unix_poll_idx(idx, events);
    }
    let netd_id = unsafe { SOCKS[idx].netd_id };
    let mut sink = [0u8; 8];
    let ret = netd_call(OP_POLL, netd_id, 0, 0, 0, &[], &mut sink);
    if ret == -task::ENETDOWN || ret == -task::ESRCH {
        return 0;
    }
    if ret < 0 {
        return ret;
    }
    let mut out = 0i64;
    if ret & R_IN != 0 && events & POLLIN_BIT != 0 {
        out |= POLLIN_BIT as i64;
    }
    if ret & R_OUT != 0 && events & POLLOUT_BIT != 0 {
        out |= POLLOUT_BIT as i64;
    }
    // Linux reports these unconditionally: they describe socket state, not a
    // requested event. A failed non-blocking connect is POLLERR (and still
    // POLLOUT, so the caller's SO_ERROR check works); a fully closed stream
    // is POLLHUP even when the caller only asked for POLLIN.
    if ret & R_ERR != 0 {
        out |= POLLERR_BIT as i64;
    }
    if ret & R_HUP != 0 {
        out |= POLLHUP_BIT as i64;
    }
    out
}

/// `recvfrom(2)` on a connected socket. `from`/`fromlen` are ignored for now:
/// netd's proxy does not report peer addresses back through the facade.
pub fn sock_recv(fd: u32, buf: *mut u8, len: usize, _flags: u16) -> i64 {
    // `buf` is a kernel buffer here (sys_read validates the user pointer at
    // its own boundary). Do NOT validate it as a user address: sys_recvmsg
    // passes its own kernel-stack scratch buffer through this helper.
    if buf.is_null() || len == 0 {
        return 0;
    }
    let idx = match slot_of(fd) {
        Some(i) => i,
        None => return -task::EBADF,
    };
    if unsafe { SOCKS[idx].kind } != KIND_INET {
        return unix_recv_idx(idx, unsafe {
            core::slice::from_raw_parts_mut(buf, len)
        }, fd_nonblock(fd) || (_flags & MSG_DONTWAIT) != 0, (_flags & MSG_PEEK) != 0);
    }
    let netd_id = unsafe { SOCKS[idx].netd_id };
    let want = core::cmp::min(len, MAX_XFER);
    let mut out = [0u8; MAX_XFER];
    // The max read rides in the flags word (u16, and MAX_XFER = 1460 fits);
    // the request carries no payload, so the header's len field is 0.
    let mut fl = want as u16;
    if task::has_alarm_handler() {
        fl |= RX_INTR;
    }
    if fd_nonblock(fd) || (_flags & MSG_DONTWAIT) != 0 {
        fl |= RX_DONTWAIT;
    }
    if (_flags & MSG_PEEK) != 0 {
        fl |= RX_PEEK;
    }
    let ret = netd_call(OP_RECV, netd_id, 0, 0, fl, &[], &mut out);
    if ret <= 0 {
        return ret;
    }
    let n = core::cmp::min(ret as usize, want);
    unsafe {
        core::ptr::copy_nonoverlapping(out.as_ptr(), buf, n);
    }
    n as i64
}

/// `recvfrom(2)`. netd prefixes the payload with the 8-byte peer address, so
/// the kernel can fill the caller's `struct sockaddr_in` itself.
pub fn sock_recvfrom(
    fd: u32,
    buf: *mut u8,
    len: usize,
    _flags: u16,
    out_addr: &mut u32,
    out_port: &mut u16,
) -> i64 {
    // `buf` is a kernel buffer supplied by the caller (sys_recvfrom forwards
    // the validated user pointer, sys_recvmsg passes a kernel-stack scratch
    // buffer). Validating it here as a user address wrongly rejects
    // recvmsg's internal buffer, which lives in the identity-mapped kernel
    // half with US=0.
    if buf.is_null() || len == 0 {
        return 0;
    }
    let idx = match slot_of(fd) {
        Some(i) => i,
        None => return -task::EBADF,
    };
    if unsafe { SOCKS[idx].kind } != KIND_INET {
        *out_addr = 0;
        *out_port = 0;
        return unix_recv_idx(idx, unsafe {
            core::slice::from_raw_parts_mut(buf, len)
        }, fd_nonblock(fd) || (_flags & MSG_DONTWAIT) != 0, (_flags & MSG_PEEK) != 0);
    }
    let netd_id = unsafe { SOCKS[idx].netd_id };
    let want = core::cmp::min(len, MAX_XFER);
    let mut out = [0u8; META + MAX_XFER];
    let mut fl = want as u16;
    if task::has_alarm_handler() {
        fl |= RX_INTR;
    }
    if fd_nonblock(fd) || (_flags & MSG_DONTWAIT) != 0 {
        fl |= RX_DONTWAIT;
    }
    if (_flags & MSG_PEEK) != 0 {
        fl |= RX_PEEK;
    }
    let ret = netd_call(OP_RECVFROM, netd_id, 0, 0, fl, &[], &mut out);
    if ret <= 0 {
        return ret;
    }
    let total = core::cmp::min(ret as usize, META + want);
    if total < META {
        // Defensive: netd should always prefix a peer address here.
        let n = core::cmp::min(total, want);
        unsafe { core::ptr::copy_nonoverlapping(out.as_ptr(), buf, n); }
        return n as i64;
    }
    *out_addr = u32::from_be_bytes([out[0], out[1], out[2], out[3]]);
    *out_port = u16::from_be_bytes([out[4], out[5]]);
    let n = core::cmp::min(total - META, want);
    unsafe {
        core::ptr::copy_nonoverlapping(out.as_ptr().add(META), buf, n);
    }
    n as i64
}

/// `shutdown(2)`.
pub fn sock_shutdown(fd: u32, how: u32) -> i64 {
    let idx = match slot_of(fd) {
        Some(i) => i,
        None => return -task::EBADF,
    };
    if unsafe { SOCKS[idx].kind } != KIND_INET {
        return unix_shutdown_idx(idx, how);
    }
    let netd_id = unsafe { SOCKS[idx].netd_id };
    let mut out = [0u8; 0];
    netd_call(OP_SHUTDOWN, netd_id, 0, 0, how as u16, &[], &mut out)
}

/// `bind(2)`. Not yet wired to netd's listener table; present so a program
/// that probes for it gets a coherent answer rather than -ENOSYS.
pub fn sock_bind(fd: u32, addr: u32, port: u16) -> i64 {
    let idx = match slot_of(fd) {
        Some(i) => i,
        None => return -task::EBADF,
    };
    let netd_id = unsafe { SOCKS[idx].netd_id };
    let mut out = [0u8; 0];
    netd_call(OP_BIND, netd_id, addr, port, 0, &[], &mut out)
}

/// `getsockname(2)` / `getpeername(2)`.
pub fn sock_name(fd: u32, peer: bool, addr: &mut u32, port: &mut u16) -> i64 {
    let idx = match slot_of(fd) {
        Some(i) => i,
        None => return -task::EBADF,
    };
    let netd_id = unsafe { SOCKS[idx].netd_id };
    let mut out = [0u8; META];
    let ret = netd_call(OP_NAME, netd_id, 0, 0, peer as u16, &[], &mut out);
    if ret < 0 {
        return ret;
    }
    if ret < META as i64 {
        return -task::EIO;
    }
    *addr = u32::from_be_bytes([out[0], out[1], out[2], out[3]]);
    *port = u16::from_be_bytes([out[4], out[5]]);
    0
}

pub fn sock_unix_name(fd: u32, peer: bool, out: &mut [u8; UNIX_NAME_MAX]) -> usize {
    let idx = match slot_of(fd) { Some(i) => i, None => return 0 };
    let u = unix_sock(idx);
    let (src, n) = if peer { (&u.peer, u.peer_len) } else { (&u.name, u.name_len) };
    let n = core::cmp::min(n, UNIX_NAME_MAX);
    out[..n].copy_from_slice(&src[..n]);
    n
}

/// Release a parked recv(2) token after a signal interrupted the syscall.
pub fn sock_cancel(fd: u32) -> i64 {
    let idx = match slot_of(fd) {
        Some(i) => i,
        None => return -task::EBADF,
    };
    let netd_id = unsafe { SOCKS[idx].netd_id };
    let mut out = [0u8; 0];
    netd_call(OP_CANCEL, netd_id, 0, 0, 0, &[], &mut out)
}

/// `listen(2)`.
pub fn sock_listen(fd: u32, backlog: u32) -> i64 {
    let idx = match slot_of(fd) {
        Some(i) => i,
        None => return -task::EBADF,
    };
    if unsafe { SOCKS[idx].kind } != KIND_INET {
        return unix_listen_idx(idx, backlog);
    }
    let netd_id = unsafe { SOCKS[idx].netd_id };
    let mut out = [0u8; 0];
    let r = netd_call(OP_LISTEN, netd_id, 0, 0, backlog as u16, &[], &mut out);
    if r == 0 {
        unsafe { SOCKS[idx].listening = true; }
    }
    r
}

/// `SO_ACCEPTCONN`: true for a listening socket, false for a connection.
pub fn sock_accepting(fd: u32) -> bool {
    let i = match slot_of(fd) { Some(i) => i, None => return false };
    let s = unsafe { &SOCKS[i] };
    s.kind == KIND_UNIX_LISTEN || s.listening
}

fn apply_sock_flags(fd: i64, flags: i32) {
    const SOCK_NONBLOCK: i32 = 0x800;
    const SOCK_CLOEXEC: i32 = 0x8_0000;
    if fd < 0 { return; }
    if let Some(t) = crate::vfs::get_fd_table() {
        let ufd = fd as usize;
        if ufd < crate::vfs::MAX_FDS_PER_TASK && t[ufd].used {
            if (flags & SOCK_NONBLOCK) != 0 { t[ufd].flags |= 0x800; }
            if (flags & SOCK_CLOEXEC) != 0 { t[ufd].flags |= 0x8_0000; }
        }
    }
}

/// `accept(2)`. netd replies with the new socket's id; a kernel slot and fd
/// are allocated to match.
pub fn sock_accept(fd: u32) -> i64 {
    sock_accept4(fd, core::ptr::null_mut(), core::ptr::null_mut(), 0)
}

fn fill_unix_sockaddr(fd: u32, addr: *mut u8, addrlen: *mut u32) {
    if addr.is_null() || addrlen.is_null() { return; }
    if !task::user_range_valid(addrlen as u64, 4, true) { return; }
    let want = unsafe { core::ptr::read_volatile(addrlen) } as usize;
    let mut sa = [0u8; 110]; // sockaddr_un
    sa[0] = 1; // AF_UNIX
    let mut name = [0u8; UNIX_NAME_MAX];
    let n = sock_unix_name(fd, true, &mut name);
    let copy_n = core::cmp::min(n, sa.len().saturating_sub(2));
    if copy_n > 0 { sa[2..2 + copy_n].copy_from_slice(&name[..copy_n]); }
    let full = 2 + copy_n;
    let out_n = core::cmp::min(want, sa.len());
    if !task::user_range_valid(addr as u64, out_n, true) { return; }
    unsafe {
        core::ptr::copy_nonoverlapping(sa.as_ptr(), addr, out_n);
        core::ptr::write_volatile(addrlen, full as u32);
    }
}

pub fn sock_accept4(fd: u32, addr: *mut u8, addrlen: *mut u32, flags: i32) -> i64 {
    const SOCK_NONBLOCK: i32 = 0x800;
    const SOCK_CLOEXEC: i32 = 0x8_0000;
    if (flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC)) != 0 {
        return -task::EINVAL;
    }
    let idx = match slot_of(fd) {
        Some(i) => i,
        None => return -task::EBADF,
    };
    if unsafe { SOCKS[idx].kind } != KIND_INET {
        // Linux: blocking depends on the listening socket; SOCK_NONBLOCK affects only the new fd.
        let r = unix_accept_idx(idx, fd_nonblock(fd));
        if r >= 0 {
            fill_unix_sockaddr(r as u32, addr, addrlen);
            apply_sock_flags(r, flags);
        }
        return r;
    }
    let netd_id = unsafe { SOCKS[idx].netd_id };
    let mut out = [0u8; 8];
    let nonblock = fd_nonblock(fd);
    let ret = netd_call(OP_ACCEPT, netd_id, 0, 0, if nonblock { 1 } else { 0 }, &[], &mut out);
    if ret < 0 {
        return ret;
    }
    let new_id = ret as u32;
    let peer_ip = u32::from_be_bytes([out[0], out[1], out[2], out[3]]);
    let peer_port = u16::from_be_bytes([out[4], out[5]]);
    let nidx = match alloc_slot(new_id, KIND_INET,
                                unsafe { SOCKS[idx].stype }, unsafe { SOCKS[idx].domain }) {
        Some(i) => i,
        None => {
            let mut sink = [0u8; 0];
            netd_call(OP_CLOSE, new_id, 0, 0, 0, &[], &mut sink);
            return -task::EMFILE;
        }
    };
    let fd_flags = task::FD_SOCK
        | if (flags & SOCK_NONBLOCK) != 0 { 0x800 } else { 0 }
        | if (flags & SOCK_CLOEXEC) != 0 { 0x8_0000 } else { 0 };
    match crate::vfs::alloc_fd(SOCK_INODE_BASE + nidx, fd_flags) {
        Some(nfd) => {
            // Fill peer sockaddr_in if caller provided buffer and netd returned metadata.
            if !addr.is_null() && !addrlen.is_null() {
                if task::user_range_valid(addrlen as u64, 4, true) {
                    let want = unsafe { core::ptr::read_volatile(addrlen) } as usize;
                    let mut sa = [0u8; 16];
                    sa[0] = 2; // AF_INET
                    sa[2..4].copy_from_slice(&peer_port.to_be_bytes());
                    sa[4..8].copy_from_slice(&peer_ip.to_be_bytes());
                    let out_n = core::cmp::min(want, sa.len());
                    if task::user_range_valid(addr as u64, out_n, true) {
                        unsafe {
                            core::ptr::copy_nonoverlapping(sa.as_ptr(), addr, out_n);
                            core::ptr::write_volatile(addrlen, 16u32);
                        }
                    }
                }
            }
            nfd as i64
        }
        None => {
            free_slot(nidx);
            let mut sink = [0u8; 0];
            netd_call(OP_CLOSE, new_id, 0, 0, 0, &[], &mut sink);
            -task::EMFILE
        }
    }
}

/// Release a socket held by pseudo-inode `inode`.
///
/// Called from `vfs::close_fd`, which is the single choke point for descriptor
/// release — both `close(2)` and task exit go through it, exactly as pipe ends
/// are released there. netd is told to tear the connection down, but the
/// kernel slot is freed even if that round trip fails: a dead netd must not
/// leak slots, or the next `socket()` fails for reasons the caller cannot see
/// or fix.
pub fn sock_close_inode(inode: usize) {
    let idx = match sock_idx_of(inode) {
        Some(i) => i,
        None => return,
    };
    let socks = unsafe { &SOCKS };
    if !socks[idx].used {
        return;
    }
    // Reference counting, pr modelled on pipes: one fd entry closing is a
    // reference release, not a teardown. The last close is the one that
    // reaches netd, which is what keeps a dup2'd socket alive after the
    // program drops the fd it was first allocated on.
    if socks[idx].refs > 1 {
        unsafe { SOCKS[idx].refs -= 1; }
        return;
    }
    if socks[idx].kind != KIND_INET {
        unix_close_idx(idx);
        free_slot(idx);
        return;
    }
    let netd_id = socks[idx].netd_id;
    let mut out = [0u8; 0];
    netd_call(OP_CLOSE, netd_id, 0, 0, 0, &[], &mut out);
    free_slot(idx);
}

/// A new fd entry now points at this slot (fork inheritance and dup2). One
/// increment per new entry, matching the pipe scheme; unbalanced increments
/// would pin sockets forever, so every duplication site pairs with a close
/// site through `sock_close_inode`.
pub fn sock_inc_refs(inode: usize) {
    if let Some(i) = sock_idx_of(inode) {
        unsafe {
            if SOCKS[i].used {
                SOCKS[i].refs += 1;
            }
        }
    }
}

pub fn sock_socketpair(domain: i32, ty: i32, _proto: i32, sv: *mut u32) -> i64 {
    const AF_UNIX: i32 = 1;
    const SOCK_STREAM: i32 = 1;
    const SOCK_NONBLOCK: i32 = 0x800;
    const SOCK_CLOEXEC: i32 = 0x8_0000;
    if (ty & !(0xf | SOCK_NONBLOCK | SOCK_CLOEXEC)) != 0 {
        return -task::EINVAL;
    }
    let base_ty = ty & 0xf;
    if domain != AF_UNIX || base_ty != SOCK_STREAM {
        return -task::ESOCKTYPE;
    }
    if sv.is_null() || !task::user_range_valid(sv as u64, 8, true) {
        return -task::EFAULT;
    }
    let a = match alloc_slot(0, KIND_UNIX_CONN, 1, 1) {
        Some(i) => i, None => return -task::EMFILE,
    };
    let b = match alloc_slot(0, KIND_UNIX_CONN, 1, 1) {
        Some(i) => i,
        None => { free_slot(a); return -task::EMFILE; }
    };
    let cid = match unsafe { (0..UNIX_CONNS).find(|&i| !UNIX_CONN_TAB[i].used) } {
        Some(i) => i,
        None => { free_slot(a); free_slot(b); return -task::ENOMEM; }
    };
    unsafe {
        UNIX_SOCKS[a] = UnixSock::empty();
        UNIX_SOCKS[b] = UnixSock::empty();
        let c = &mut UNIX_CONN_TAB[cid];
        *c = UnixConn::empty();
        c.used = true;
        c.client_slot = a;
        c.server_slot = b;
    }
    let fd_flags = task::FD_SOCK
        | if (ty & SOCK_NONBLOCK) != 0 { 0x800 } else { 0 }
        | if (ty & SOCK_CLOEXEC) != 0 { 0x8_0000 } else { 0 };
    let fd_a = match crate::vfs::alloc_fd(SOCK_INODE_BASE + a, fd_flags) {
        Some(fd) => fd as u32,
        None => { unsafe { UNIX_CONN_TAB[cid].used = false; } free_slot(a); free_slot(b); return -task::EMFILE; }
    };
    let fd_b = match crate::vfs::alloc_fd(SOCK_INODE_BASE + b, fd_flags) {
        Some(fd) => fd as u32,
        None => {
            let _ = crate::vfs::close_fd(fd_a as usize);
            unsafe { UNIX_CONN_TAB[cid].used = false; }
            free_slot(a); free_slot(b);
            return -task::EMFILE;
        }
    };
    let ua = unix_sock(a); ua.kind = KIND_UNIX_CONN; ua.conn = cid; ua.role = ROLE_CLIENT;
    let ub = unix_sock(b); ub.kind = KIND_UNIX_CONN; ub.conn = cid; ub.role = ROLE_SERVER;
    unsafe {
        core::ptr::write_volatile(sv, fd_a);
        core::ptr::write_volatile(sv.add(1), fd_b);
    }
    0
}

