//! Secret input reading with no-echo prompting on interactive Unix terminals.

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

#[cfg(not(unix))]
fn read_line_no_echo(stdin: &io::Stdin) -> io::Result<String> {
    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    Ok(line)
}
