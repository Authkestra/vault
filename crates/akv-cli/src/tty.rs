//! Secret input reading with no-echo prompting on interactive terminals.

use std::io::{self, BufRead, BufReader, IsTerminal, Write};

/// Read a secret from a buffered reader, stripping trailing line endings and
/// rejecting empty input.
pub fn read_secret_from_reader<R: BufRead>(mut reader: R) -> io::Result<String> {
    let mut input = String::new();
    reader.read_line(&mut input)?;
    normalize_secret(input)
}

/// Read a secret from stdin when piped, or prompt without echo when attached to
/// a terminal.
pub fn read_secret(service: &str, account: &str) -> io::Result<String> {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return read_secret_from_reader(BufReader::new(stdin.lock()));
    }

    let mut stderr = io::stderr();
    write!(stderr, "Enter secret for {service}/{account}: ")?;
    stderr.flush()?;

    let line = read_line_no_echo(&stdin)?;
    writeln!(stderr)?;
    normalize_secret(line)
}

fn normalize_secret(mut input: String) -> io::Result<String> {
    while input.ends_with(['\r', '\n']) {
        input.pop();
    }
    if input.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "secret value cannot be empty",
        ));
    }
    Ok(input)
}

#[cfg(unix)]
fn read_line_no_echo(stdin: &io::Stdin) -> io::Result<String> {
    use std::mem::MaybeUninit;

    struct EchoGuard {
        fd: libc::c_int,
        original: libc::termios,
    }

    impl Drop for EchoGuard {
        fn drop(&mut self) {
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
            }
        }
    }

    let fd = libc::STDIN_FILENO;
    let mut termios = MaybeUninit::<libc::termios>::uninit();
    if unsafe { libc::tcgetattr(fd, termios.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let original = unsafe { termios.assume_init() };
    let mut hidden = original;
    hidden.c_lflag &= !libc::ECHO;

    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &hidden) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let _guard = EchoGuard { fd, original };

    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    Ok(line)
}

#[cfg(windows)]
fn read_line_no_echo(stdin: &io::Stdin) -> io::Result<String> {
    type Handle = *mut core::ffi::c_void;
    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const ENABLE_ECHO_INPUT: u32 = 0x0004;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;

    unsafe extern "system" {
        fn GetStdHandle(std_handle: u32) -> Handle;
        fn GetConsoleMode(console_handle: Handle, mode: *mut u32) -> i32;
        fn SetConsoleMode(console_handle: Handle, mode: u32) -> i32;
    }

    struct ConsoleModeGuard {
        handle: Handle,
        original: u32,
    }

    impl Drop for ConsoleModeGuard {
        fn drop(&mut self) {
            unsafe {
                SetConsoleMode(self.handle, self.original);
            }
        }
    }

    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }

    let mut original = 0u32;
    if unsafe { GetConsoleMode(handle, &mut original) } == 0 {
        return Err(io::Error::last_os_error());
    }

    let hidden = original & !ENABLE_ECHO_INPUT;
    if unsafe { SetConsoleMode(handle, hidden) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _guard = ConsoleModeGuard { handle, original };

    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    Ok(line)
}

#[cfg(not(any(unix, windows)))]
fn read_line_no_echo(_stdin: &io::Stdin) -> io::Result<String> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "cannot disable terminal echo on this platform; pipe the secret via stdin instead",
    ))
}
