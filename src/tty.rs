use crate::spinlock::Mutex;
use crate::vfs_core::types::*;
use crate::vfs_core::VnodeOps;
use crate::serial;
use core::sync::atomic::{AtomicBool, Ordering};

const TTY_BUFFER_SIZE: usize = 4096;
const VGA_WIDTH: usize = 80;
const VGA_HEIGHT: usize = 25;

static DEBUG_ENABLED: AtomicBool = AtomicBool::new(false);

macro_rules! debug {
    ($($arg:tt)*) => {
        if DEBUG_ENABLED.load(Ordering::Relaxed) {
            serial::write_str("[TTY] ");
            serial::write_str(&alloc::format!($($arg)*));
            serial::write_str("\n");
        }
    };
}

pub struct TtyDevice {
    input_buf: Mutex<InputBuffer>,
    output_buf: Mutex<OutputBuffer>,
    termios: Mutex<Termios>,
    winsize: Mutex<Winsize>,
    fg_pgrp: Mutex<i32>,
}

struct InputBuffer {
    buf: [u8; TTY_BUFFER_SIZE],
    head: usize,
    tail: usize,
    count: usize,
    line_ready: bool,
    echo: bool,
    canonical: bool,
}

struct OutputBuffer {
    buf: [u8; TTY_BUFFER_SIZE],
    head: usize,
    tail: usize,
}

/// Termios mirrored from the user TCSETS/TCGETS buffers. Field order must stay
/// fixed (it is read/written across the syscall boundary without an explicit
/// layout contract on the other side), so pin it with repr(C).
///
/// NOTE: this is 48 bytes; glibc/musl's struct termios on x86-64 is 60. The
/// ioctl handlers copy only size_of::<Termios>() bytes in either direction,
/// so userland keeps its own tail bytes; flags still line up because the four
/// c_*flag fields match Linux's offsets. A future port should grow c_cc[] to
/// 44 and the TCGETS/TCSETS copy length to 60 for full parity.
#[repr(C)]
struct Termios {
    c_iflag: u32,
    c_oflag: u32,
    c_cflag: u32,
    c_lflag: u32,
    c_cc: [u8; 32],
}

struct Winsize {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
}

impl TtyDevice {
    pub const fn new() -> Self {
        TtyDevice {
            input_buf: Mutex::new(InputBuffer {
                buf: [0; TTY_BUFFER_SIZE],
                head: 0,
                tail: 0,
                count: 0,
                line_ready: false,
                echo: true,
                canonical: true,
            }),
            output_buf: Mutex::new(OutputBuffer {
                buf: [0; TTY_BUFFER_SIZE],
                head: 0,
                tail: 0,
            }),
            termios: Mutex::new(Termios {
                c_iflag: 0,
                c_oflag: 0,
                c_cflag: 0,
                c_lflag: ICANON | ECHO | ECHOE | ISIG,
                // Default control chars, Linux compatible:
                //   VINTR(0)=^C, VQUIT(1)=^\ , VERASE(2)=DEL, VKILL(3)=^U,
                //   VEOF(4)=^D, VSTART(8)=^Q, VSTOP(9)=^S, VSUSP(10)=^Z.
                c_cc: [0x03, 0x1c, 0x7f, 0x15, 0x04, 0, 0, 0, 0x11, 0x13, 0x1a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            }),
            winsize: Mutex::new(Winsize {
                ws_row: VGA_HEIGHT as u16,
                ws_col: VGA_WIDTH as u16,
                ws_xpixel: 0,
                ws_ypixel: 0,
            }),
            fg_pgrp: Mutex::new(1),
        }
    }

    fn push_input(&self, c: u8) {
        let echo: bool;
        let canonical: bool;
        let isig: bool;
        let vintr: u8;
        {
            // Lock order must match set_termios() (termios then input_buf),
            // else an SMP interleave with TCSETS deadlocks: keyboard IRQ holds
            // input_buf and waits on termios while a syscall holds termios and
            // waits on input_buf (ABBA).
            let termios = self.termios.lock();
            let input = self.input_buf.lock();
            echo = termios.c_lflag & ECHO != 0 && input.echo;
            canonical = termios.c_lflag & ICANON != 0;
            isig = termios.c_lflag & ISIG != 0;
            vintr = termios.c_cc[0]; // VINTR = ^C (0x03)
        }

        // ISIG special characters. Ctrl+C must never enter the input buffer;
        // it is turned into SIGINT to the foreground process group instead.
        if isig && vintr != 0 && c == vintr {
            crate::serial::write_str("^C\n");
            crate::task::signal_foreground_group(crate::task::SIGINT);
            return;
        }

        let mut input = self.input_buf.lock();

        if input.count >= TTY_BUFFER_SIZE {
            return;
        }

        if canonical {
            if c == b'\n' || c == b'\r' {
                input.line_ready = true;
            }
        }

        if echo {
            self.put_char_raw(c);
        }

        let head = input.head;
        input.buf[head] = c;
        input.head = (head + 1) % TTY_BUFFER_SIZE;
        input.count += 1;
    }

    fn pop_input(&self, buf: &mut [u8]) -> usize {
        let canonical = {
            let termios = self.termios.lock();
            termios.c_lflag & ICANON != 0
        };

        let mut input = self.input_buf.lock();

        if input.count == 0 {
            return 0;
        }

        if canonical && !input.line_ready {
            return 0;
        }

        let mut read = 0;
        while read < buf.len() && input.count > 0 {
            let tail = input.tail;
            let c = input.buf[tail];
            buf[read] = c;
            input.tail = (tail + 1) % TTY_BUFFER_SIZE;
            input.count -= 1;
            read += 1;

            if canonical && (c == b'\n' || c == b'\r') {
                // A line was consumed. Keep line_ready asserted if there is
                // still an unconsumed newline in the buffer (multiple lines
                // arrived in one burst), so the next read returns immediately
                // instead of blocking on input that is already there.
                input.line_ready = (0..input.count).any(|i| {
                    let c2 = input.buf[(input.tail + i) % TTY_BUFFER_SIZE];
                    c2 == b'\n' || c2 == b'\r'
                });
                break;
            }
        }
        read
    }

    fn put_char_raw(&self, c: u8) {
        match c {
            b'\n' => crate::vga::write_str("\n"),
            b'\r' => crate::vga::write_str("\r"),
            b'\t' => crate::vga::write_str("    "),
            b'\x08' | 0x7F => crate::vga::write_str("\x08 \x08"),
            c if c >= 0x20 && c <= 0x7E => crate::vga::write_char(c as char),
            _ => {}
        }
    }

    fn flush_vga_run(data: &[u8], start: &mut Option<usize>, end: usize) {
        let st = match start.take() {
            Some(v) => v,
            None => return,
        };
        if st >= end { return; }
        // The run only contains bytes in 0x20..=0x7E, so this is valid UTF-8.
        let s = unsafe { core::str::from_utf8_unchecked(&data[st..end]) };
        crate::vga::write_str(s);
    }

    fn write_output(&self, data: &[u8]) -> usize {
        // One locked, FIFO-aware serial write for the whole buffer instead of
        // a lock + port wait per byte. The screen path batches printable runs
        // for the same reason (one FB_LOCK per line, not per character).
        crate::serial::write_bytes(data);
        let written = data.len();
        let mut esc_buf = [0u8; 64];
        let mut esc_len = 0usize;
        let mut in_esc = false;
        let mut run_start: Option<usize> = None;
        for (i, &c) in data.iter().enumerate() {
            if in_esc {
                if esc_len < esc_buf.len() {
                    esc_buf[esc_len] = c;
                    esc_len += 1;
                }
                // A CSI sequence is "ESC [ params... final" where final is the
                // FIRST byte in 0x40-0x7E after the '[' (0x5B) that starts the
                // parameter bytes. The '[' itself must NOT terminate the
                // sequence (it is 0x5B, inside 0x40-0x7E). Flush the whole
                // sequence once its final byte arrives or the buffer fills.
                if esc_len >= 3 && (0x40..=0x7E).contains(&c) {
                    if let Ok(s) = core::str::from_utf8(&esc_buf[..esc_len]) {
                        crate::vga::write_str(s);
                    }
                    in_esc = false;
                    esc_len = 0;
                } else if esc_len >= esc_buf.len() {
                    if let Ok(s) = core::str::from_utf8(&esc_buf[..esc_len]) {
                        crate::vga::write_str(s);
                    }
                    in_esc = false;
                    esc_len = 0;
                }
            } else if c == 0x1B {
                Self::flush_vga_run(data, &mut run_start, i);
                in_esc = true;
                esc_buf[0] = c;
                esc_len = 1;
                // A lone ESC with no following byte: emit nothing (keep pending)
            } else if (0x20..=0x7E).contains(&c) {
                if run_start.is_none() { run_start = Some(i); }
            } else {
                Self::flush_vga_run(data, &mut run_start, i);
                self.put_char_raw(c);
            }
        }
        Self::flush_vga_run(data, &mut run_start, data.len());
        written
    }

    /// Return the foreground process group owning this TTY. Shells use this via
    /// `tcgetpgrp(0)` to decide whether they are in the foreground; if it does
    /// not match their own pgrp they stop themselves with SIGTTIN. Returning a
    /// stale/zero value here is what made ash hang before printing a prompt.
    pub fn get_fg_pgrp(&self) -> i32 {
        *self.fg_pgrp.lock()
    }

    /// Set the foreground process group (tcsetpgrp).
    pub fn set_fg_pgrp(&self, pg: i32) {
        *self.fg_pgrp.lock() = pg;
    }

    fn get_termios(&self, buf: &mut [u8]) -> Result<usize, &'static str> {
        let termios = self.termios.lock();
        if buf.len() < core::mem::size_of::<Termios>() {
            return Err("buffer too small");
        }
        unsafe {
            core::ptr::copy_nonoverlapping(
                &*termios as *const Termios as *const u8,
                buf.as_mut_ptr(),
                core::mem::size_of::<Termios>()
            );
        }
        Ok(core::mem::size_of::<Termios>())
    }

    fn set_termios(&self, buf: &[u8]) -> Result<usize, &'static str> {
        if buf.len() < core::mem::size_of::<Termios>() {
            return Err("buffer too small");
        }
        let mut termios = self.termios.lock();
        unsafe {
            core::ptr::copy_nonoverlapping(
                buf.as_ptr(),
                &mut *termios as *mut Termios as *mut u8,
                core::mem::size_of::<Termios>()
            );
        }
        let mut input = self.input_buf.lock();
        input.echo = termios.c_lflag & ECHO != 0;
        input.canonical = termios.c_lflag & ICANON != 0;
        Ok(core::mem::size_of::<Termios>())
    }

    fn get_winsize(&self, buf: &mut [u8]) -> Result<usize, &'static str> {
        let ws = self.winsize.lock();
        if buf.len() < core::mem::size_of::<Winsize>() {
            return Err("buffer too small");
        }
        unsafe {
            core::ptr::copy_nonoverlapping(
                &*ws as *const Winsize as *const u8,
                buf.as_mut_ptr(),
                core::mem::size_of::<Winsize>()
            );
        }
        Ok(core::mem::size_of::<Winsize>())
    }
}

const TCGETS: u64 = 0x5401;
const TCSETS: u64 = 0x5402;
const TCSETSW: u64 = 0x5403;
const TCSETSF: u64 = 0x5404;
const TIOCGWINSZ: u64 = 0x5413;
const TIOCSWINSZ: u64 = 0x5414;
const TIOCGPGRP: u64 = 0x540F;
const TIOCSPGRP: u64 = 0x5410;
const TCFLSH: u64 = 0x540B;

const ICANON: u32 = 0x00000002;
const ECHO: u32 = 0x00000008;
const ECHOE: u32 = 0x00000010;
const ISIG: u32 = 0x00000001;

impl VnodeOps for TtyDevice {
    fn read(&self, _ino: u64, _offset: u64, buf: &mut [u8]) -> Result<usize, &'static str> {
        if buf.is_empty() {
            return Ok(0);
        }
        crate::serial::write_str("");
        loop {
            let n = self.pop_input(buf);
            if n > 0 {
                return Ok(n);
            }
            // No complete line available (canonical mode) or no data at all
            // Check serial port for input (for -serial stdio)
            if let Some(c) = crate::serial::read_byte_nonblocking() {
                self.put_char_raw(c);
                self.push_input(c);
                continue;
            }
            // No input available. The kernel disables timer preemption inside a
            // syscall (syscall_entry cli + timer_schedule's in_syscall() guard),
            // so a bare spin here would monopolize the CPU and starve every
            // other task (observed: a blocking console read in the runit shell
            // service froze with its threads forever). Sleep one PIT tick per
            // iteration and re-check input on every resume -- and, critically,
            // a BLOCKED reader lets the scheduler reach its idle loop
            // (sti; hlt), which is what actually delivers the pending PIT
            // edge: with only spinners on the CPU, IF stayed 0 and every
            // timed wakeup in the system froze.
            crate::task::sys_sleep(1);
        }
    }

    fn write(&self, _ino: u64, _offset: u64, buf: &[u8]) -> Result<usize, &'static str> {
        if buf.is_empty() {
            return Ok(0);
        }
        debug!("write called, buf_len={}", buf.len());
        let n = self.write_output(buf);
        Ok(n)
    }

    fn ioctl(&self, _ino: u64, request: u64, arg: u64) -> Result<usize, &'static str> {
        debug!("ioctl request=0x{:x} arg=0x{:x}", request, arg);
        match request {
            TCGETS => {
                if arg == 0 {
                    return Err("EFAULT");
                }
                if !crate::task::user_range_valid(arg, core::mem::size_of::<Termios>(), true) {
                    return Err("EFAULT");
                }
                let mut termios = [0u8; core::mem::size_of::<Termios>()];
                self.get_termios(&mut termios)?;
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        termios.as_ptr(),
                        arg as *mut u8,
                        termios.len()
                    );
                }
                Ok(0)
            }
            TCSETS | TCSETSW | TCSETSF => {
                if arg == 0 {
                    return Err("EFAULT");
                }
                if !crate::task::user_range_valid(arg, core::mem::size_of::<Termios>(), false) {
                    return Err("EFAULT");
                }
                let mut termios = [0u8; core::mem::size_of::<Termios>()];
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        arg as *const u8,
                        termios.as_mut_ptr(),
                        termios.len()
                    );
                }
                self.set_termios(&termios)?;
                Ok(0)
            }
            TIOCGWINSZ => {
                if arg == 0 {
                    return Err("EFAULT");
                }
                if !crate::task::user_range_valid(arg, core::mem::size_of::<Winsize>(), true) {
                    return Err("EFAULT");
                }
                let mut ws = [0u8; core::mem::size_of::<Winsize>()];
                self.get_winsize(&mut ws)?;
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        ws.as_ptr(),
                        arg as *mut u8,
                        ws.len()
                    );
                }
                Ok(0)
            }
            TIOCSWINSZ => {
                if arg == 0 {
                    return Err("EFAULT");
                }
                if !crate::task::user_range_valid(arg, core::mem::size_of::<Winsize>(), false) {
                    return Err("EFAULT");
                }
                let mut ws = [0u8; core::mem::size_of::<Winsize>()];
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        arg as *const u8,
                        ws.as_mut_ptr(),
                        ws.len()
                    );
                }
                let mut winsize = self.winsize.lock();
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        ws.as_ptr(),
                        &mut *winsize as *mut Winsize as *mut u8,
                        ws.len()
                    );
                }
                Ok(0)
            }
            TIOCGPGRP => {
                if arg == 0 {
                    return Err("EFAULT");
                }
                if !crate::task::user_range_valid(arg, 4, true) {
                    return Err("EFAULT");
                }
                let pgrp = self.get_fg_pgrp();
                unsafe {
                    *(arg as *mut i32) = pgrp;
                }
                Ok(0)
            }
            TIOCSPGRP => {
                if arg == 0 {
                    return Err("EFAULT");
                }
                if !crate::task::user_range_valid(arg, 4, false) {
                    return Err("EFAULT");
                }
                let pgrp = unsafe { *(arg as *const i32) };
                self.set_fg_pgrp(pgrp);
                Ok(0)
            }
            TCFLSH => {
                let mut input = self.input_buf.lock();
                input.head = 0;
                input.tail = 0;
                input.count = 0;
                input.line_ready = false;
                Ok(0)
            }
            _ => {
                debug!("unsupported ioctl 0x{:x}", request);
                Err("ENOTTY")
            }
        }
    }

    fn lookup(&self, _parent_ino: u64, _name: &[u8]) -> Result<u64, &'static str> {
        Err("ENOTDIR")
    }

    fn readdir(&self, _dir_ino: u64, _offset: u64, _buf: &mut [Dirent]) -> Result<usize, &'static str> {
        Err("ENOTDIR")
    }

    fn create(&self, _parent_ino: u64, _name: &[u8], _mode: FileMode) -> Result<u64, &'static str> {
        Err("EPERM")
    }

    fn mkdir(&self, _parent_ino: u64, _name: &[u8], _mode: FileMode) -> Result<u64, &'static str> {
        Err("EPERM")
    }

    fn remove(&self, _parent_ino: u64, _name: &[u8]) -> Result<(), &'static str> {
        Err("EPERM")
    }

    fn rmdir(&self, _parent_ino: u64, _name: &[u8]) -> Result<(), &'static str> {
        Err("EPERM")
    }

    fn stat(&self, _ino: u64) -> Result<Stat, &'static str> {
        Ok(Stat {
            dev: 5,
            ino: 1,
            mode: S_IFCHR | 0o666,
            nlink: 1,
            uid: 0,
            gid: 0,
            rdev: (5 << 8) | 0,
            size: 0,
            blksize: 0,
            blocks: 0,
            atime: 0,
            mtime: 0,
            ctime: 0,
        })
    }

    fn readlink(&self, _ino: u64) -> Result<&[u8], &'static str> {
        Err("EINVAL")
    }

    fn symlink(&self, _parent_ino: u64, _name: &[u8], _target: &[u8]) -> Result<u64, &'static str> {
        Err("EPERM")
    }

    fn rename(&self, _old_parent: u64, _old_name: &[u8], _new_parent: u64, _new_name: &[u8]) -> Result<(), &'static str> {
        Err("EPERM")
    }

    fn setattr(&self, _ino: u64, _attr: &Attr) -> Result<(), &'static str> {
        Err("EPERM")
    }

    fn getxattr(&self, _ino: u64, _name: &[u8], _value: &mut [u8]) -> Result<usize, &'static str> {
        Err("ENOTSUP")
    }

    fn setxattr(&self, _ino: u64, _name: &[u8], _value: &[u8]) -> Result<(), &'static str> {
        Err("ENOTSUP")
    }

    fn listxattr(&self, _ino: u64, _buf: &mut [u8]) -> Result<usize, &'static str> {
        Err("ENOTSUP")
    }

    fn truncate(&self, _ino: u64, _size: u64) -> Result<(), &'static str> {
        Err("EINVAL")
    }
}

pub struct ZeroDevice;

impl VnodeOps for ZeroDevice {
    fn read(&self, _ino: u64, _offset: u64, buf: &mut [u8]) -> Result<usize, &'static str> {
        for b in buf.iter_mut() {
            *b = 0;
        }
        Ok(buf.len())
    }
    fn write(&self, _ino: u64, _offset: u64, buf: &[u8]) -> Result<usize, &'static str> {
        Ok(buf.len())
    }
    fn lookup(&self, _parent_ino: u64, _name: &[u8]) -> Result<u64, &'static str> {
        Err("not a directory")
    }
    fn readdir(&self, _dir_ino: u64, _offset: u64, _buf: &mut [Dirent]) -> Result<usize, &'static str> {
        Err("not a directory")
    }
    fn create(&self, _parent_ino: u64, _name: &[u8], _mode: FileMode) -> Result<u64, &'static str> {
        Err("not a directory")
    }
    fn mkdir(&self, _parent_ino: u64, _name: &[u8], _mode: FileMode) -> Result<u64, &'static str> {
        Err("not a directory")
    }
    fn remove(&self, _parent_ino: u64, _name: &[u8]) -> Result<(), &'static str> {
        Err("not a directory")
    }
    fn rmdir(&self, _parent_ino: u64, _name: &[u8]) -> Result<(), &'static str> {
        Err("not a directory")
    }
    fn stat(&self, _ino: u64) -> Result<Stat, &'static str> {
        Err("not supported")
    }
    fn readlink(&self, _ino: u64) -> Result<&[u8], &'static str> {
        Err("not a symlink")
    }
    fn symlink(&self, _parent_ino: u64, _name: &[u8], _target: &[u8]) -> Result<u64, &'static str> {
        Err("not a directory")
    }
    fn rename(&self, _old_parent: u64, _old_name: &[u8], _new_parent: u64, _new_name: &[u8]) -> Result<(), &'static str> {
        Err("not a directory")
    }
    fn setattr(&self, _ino: u64, _attr: &Attr) -> Result<(), &'static str> {
        Err("not supported")
    }
    fn getxattr(&self, _ino: u64, _name: &[u8], _value: &mut [u8]) -> Result<usize, &'static str> {
        Err("not supported")
    }
    fn setxattr(&self, _ino: u64, _name: &[u8], _value: &[u8]) -> Result<(), &'static str> {
        Err("not supported")
    }
    fn listxattr(&self, _ino: u64, _buf: &mut [u8]) -> Result<usize, &'static str> {
        Err("not supported")
    }
    fn truncate(&self, _ino: u64, _size: u64) -> Result<(), &'static str> {
        Err("not supported")
    }
    fn ioctl(&self, _ino: u64, _request: u64, _arg: u64) -> Result<usize, &'static str> {
        Err("not supported")
    }
}

pub struct NullDevice;

impl VnodeOps for NullDevice {
    fn read(&self, _ino: u64, _offset: u64, _buf: &mut [u8]) -> Result<usize, &'static str> {
        Ok(0) // EOF: /dev/null always reads zero bytes
    }
    fn write(&self, _ino: u64, _offset: u64, buf: &[u8]) -> Result<usize, &'static str> {
        Ok(buf.len()) // Discard all written data
    }
    fn lookup(&self, _ino: u64, _name: &[u8]) -> Result<u64, &'static str> { Err("not a directory") }
    fn readdir(&self, _ino: u64, _offset: u64, _buf: &mut [Dirent]) -> Result<usize, &'static str> { Err("not a directory") }
    fn create(&self, _parent: u64, _name: &[u8], _mode: FileMode) -> Result<u64, &'static str> { Err("not a directory") }
    fn mkdir(&self, _parent: u64, _name: &[u8], _mode: FileMode) -> Result<u64, &'static str> { Err("not a directory") }
    fn remove(&self, _parent: u64, _name: &[u8]) -> Result<(), &'static str> { Err("not a directory") }
    fn rmdir(&self, _parent: u64, _name: &[u8]) -> Result<(), &'static str> { Err("not a directory") }
    fn stat(&self, _ino: u64) -> Result<Stat, &'static str> { Err("not supported") }
    fn readlink(&self, _ino: u64) -> Result<&[u8], &'static str> { Err("not a symlink") }
    fn symlink(&self, _parent: u64, _name: &[u8], _target: &[u8]) -> Result<u64, &'static str> { Err("not a directory") }
    fn rename(&self, _op: u64, _on: &[u8], _np: u64, _nn: &[u8]) -> Result<(), &'static str> { Err("not a directory") }
    fn setattr(&self, _ino: u64, _attr: &Attr) -> Result<(), &'static str> { Err("not supported") }
    fn getxattr(&self, _ino: u64, _name: &[u8], _value: &mut [u8]) -> Result<usize, &'static str> { Err("not supported") }
    fn setxattr(&self, _ino: u64, _name: &[u8], _value: &[u8]) -> Result<(), &'static str> { Err("not supported") }
    fn listxattr(&self, _ino: u64, _buf: &mut [u8]) -> Result<usize, &'static str> { Err("not supported") }
    fn truncate(&self, _ino: u64, _size: u64) -> Result<(), &'static str> { Err("not supported") }
    fn ioctl(&self, _ino: u64, _request: u64, _arg: u64) -> Result<usize, &'static str> { Err("not supported") }
}

pub struct UrandomDevice;

impl VnodeOps for UrandomDevice {
    fn read(&self, _ino: u64, offset: u64, buf: &mut [u8]) -> Result<usize, &'static str> {
        let mut seed: u64 = offset.wrapping_mul(0x9E3779B97F4A7C15);
        for i in 0..buf.len() {
            seed = seed.wrapping_mul(0x5BD1E9955BD1E995).wrapping_add(i as u64);
            buf[i] = (seed ^ (seed >> 32)) as u8;
        }
        Ok(buf.len())
    }
    fn write(&self, _ino: u64, _offset: u64, buf: &[u8]) -> Result<usize, &'static str> {
        Ok(buf.len())
    }
    fn lookup(&self, _parent_ino: u64, _name: &[u8]) -> Result<u64, &'static str> {
        Err("not a directory")
    }
    fn readdir(&self, _dir_ino: u64, _offset: u64, _buf: &mut [Dirent]) -> Result<usize, &'static str> {
        Err("not a directory")
    }
    fn create(&self, _parent_ino: u64, _name: &[u8], _mode: FileMode) -> Result<u64, &'static str> {
        Err("not a directory")
    }
    fn mkdir(&self, _parent_ino: u64, _name: &[u8], _mode: FileMode) -> Result<u64, &'static str> {
        Err("not a directory")
    }
    fn remove(&self, _parent_ino: u64, _name: &[u8]) -> Result<(), &'static str> {
        Err("not a directory")
    }
    fn rmdir(&self, _parent_ino: u64, _name: &[u8]) -> Result<(), &'static str> {
        Err("not a directory")
    }
    fn stat(&self, _ino: u64) -> Result<Stat, &'static str> {
        Err("not supported")
    }
    fn readlink(&self, _ino: u64) -> Result<&[u8], &'static str> {
        Err("not a symlink")
    }
    fn symlink(&self, _parent_ino: u64, _name: &[u8], _target: &[u8]) -> Result<u64, &'static str> {
        Err("not a directory")
    }
    fn rename(&self, _old_parent: u64, _old_name: &[u8], _new_parent: u64, _new_name: &[u8]) -> Result<(), &'static str> {
        Err("not a directory")
    }
    fn setattr(&self, _ino: u64, _attr: &Attr) -> Result<(), &'static str> {
        Err("not supported")
    }
    fn getxattr(&self, _ino: u64, _name: &[u8], _value: &mut [u8]) -> Result<usize, &'static str> {
        Err("not supported")
    }
    fn setxattr(&self, _ino: u64, _name: &[u8], _value: &[u8]) -> Result<(), &'static str> {
        Err("not supported")
    }
    fn listxattr(&self, _ino: u64, _buf: &mut [u8]) -> Result<usize, &'static str> {
        Err("not supported")
    }
    fn truncate(&self, _ino: u64, _size: u64) -> Result<(), &'static str> {
        Err("not supported")
    }
    fn ioctl(&self, _ino: u64, _request: u64, _arg: u64) -> Result<usize, &'static str> {
        Err("not supported")
    }
}

pub static NULL_DEVICE: NullDevice = NullDevice;
pub static ZERO_DEVICE: ZeroDevice = ZeroDevice;
pub static URANDOM_DEVICE: UrandomDevice = UrandomDevice;

pub static TTY_DEVICE: TtyDevice = TtyDevice::new();

pub fn push_key(c: u8) {
    TTY_DEVICE.push_input(c);
}

pub fn init() {
    debug!("TTY initialized");
}