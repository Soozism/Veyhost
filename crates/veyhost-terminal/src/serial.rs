//! Serial console transport (issue #104): open a serial device
//! 8N1 at the configured baud and hand back reader/writer halves
//! for the session worker. No new dependency: Unix configures
//! termios through `libc` (already in the lockfile), Windows
//! configures the COM port with the system `mode` command before
//! opening `\\.\COM<n>`.

use std::fs::OpenOptions;
use std::io::{Read, Write};

/// The app is a GUI-subsystem process with no console of its own:
/// spawning a console program without `CREATE_NO_WINDOW` makes
/// Windows allocate a brand-new visible cmd window for the child,
/// which flashes open and shut on every call.
fn no_console_window(cmd: &mut std::process::Command) -> &mut std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

/// Open `device` at `baud`, 8N1, raw mode. The caller validates
/// the device shape/baud first (`veyhost_core::SerialSettings`);
/// this re-checks the baud mapping it can actually program.
pub fn open_serial(
    device: &str,
    baud: u32,
) -> Result<(Box<dyn Read + Send>, Box<dyn Write + Send>), String> {
    #[cfg(unix)]
    {
        open_serial_unix(device, baud)
    }
    #[cfg(windows)]
    {
        open_serial_windows(device, baud)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (device, baud);
        Err("Serial sessions are not supported on this platform yet.".into())
    }
}

#[cfg(unix)]
fn baud_constant(baud: u32) -> Option<libc::speed_t> {
    Some(match baud {
        9600 => libc::B9600,
        19200 => libc::B19200,
        38400 => libc::B38400,
        57600 => libc::B57600,
        115200 => libc::B115200,
        230400 => libc::B230400,
        460800 => libc::B460800,
        921600 => libc::B921600,
        // B1500000/B3000000 exist on Linux, not macOS termios.
        #[cfg(target_os = "linux")]
        1500000 => libc::B1500000,
        #[cfg(target_os = "linux")]
        3000000 => libc::B3000000,
        _ => return None,
    })
}

#[cfg(unix)]
fn open_serial_unix(
    device: &str,
    baud: u32,
) -> Result<(Box<dyn Read + Send>, Box<dyn Write + Send>), String> {
    use std::os::unix::io::AsRawFd;

    let speed =
        baud_constant(baud).ok_or_else(|| format!("Unsupported serial baud rate {baud}."))?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(device)
        .map_err(|e| format!("Could not open serial device {device}: {e}"))?;
    // Raw 8N1 at the configured baud; CLOCAL so a missing modem
    // control line does not block the console, HUPCL off so
    // closing does not reset the attached device.
    unsafe {
        let fd = file.as_raw_fd();
        let mut termios: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut termios) != 0 {
            return Err(format!(
                "{device} is not a serial terminal: {}",
                std::io::Error::last_os_error()
            ));
        }
        libc::cfmakeraw(&mut termios);
        termios.c_cflag |= libc::CLOCAL | libc::CREAD;
        termios.c_cflag &= !libc::HUPCL;
        termios.c_cflag &= !libc::PARENB;
        termios.c_cflag &= !libc::CSTOPB;
        termios.c_cflag &= !libc::CSIZE;
        termios.c_cflag |= libc::CS8;
        if libc::cfsetispeed(&mut termios, speed) != 0
            || libc::cfsetospeed(&mut termios, speed) != 0
            || libc::tcsetattr(fd, libc::TCSANOW, &termios) != 0
        {
            return Err(format!(
                "Could not configure {device} at {baud} baud: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    let reader = file
        .try_clone()
        .map_err(|e| format!("Could not clone serial device {device}: {e}"))?;
    Ok((Box::new(reader), Box::new(file)))
}

#[cfg(windows)]
fn open_serial_windows(
    device: &str,
    baud: u32,
) -> Result<(Box<dyn Read + Send>, Box<dyn Write + Send>), String> {
    let mut mode = std::process::Command::new("mode");
    no_console_window(&mut mode);
    let status = mode
        .arg(format!("{device}:"))
        .arg(format!("baud={baud}"))
        .arg("parity=n")
        .arg("data=8")
        .arg("stop=1")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("Could not run `mode` to configure {device}: {e}"))?;
    if !status.success() {
        return Err(format!(
            "Could not configure {device} at {baud} baud 8N1 (mode exited {status}). \
             Check the port exists and is not in use."
        ));
    }
    let path = format!(r"\\.\{device}");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|e| format!("Could not open serial device {device}: {e}"))?;
    let reader = file
        .try_clone()
        .map_err(|e| format!("Could not clone serial device {device}: {e}"))?;
    Ok((Box::new(reader), Box::new(file)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_device_is_an_honest_error() {
        let err = match open_serial("/dev/ttyVEYHOST-NOPE0", 115200) {
            Ok(_) => panic!("missing device must not open"),
            Err(e) => e,
        };
        assert!(err.contains("ttyVEYHOST-NOPE0"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn baud_mapping_covers_configured_rates() {
        for baud in [9600, 115200, 921600] {
            assert!(baud_constant(baud).is_some());
        }
        #[cfg(target_os = "linux")]
        for baud in [1500000, 3000000] {
            assert!(baud_constant(baud).is_some());
        }
        assert!(baud_constant(12345).is_none());
    }
}
