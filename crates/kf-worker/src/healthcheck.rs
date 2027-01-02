//! `kf-worker healthcheck`: the health check of the container image, which has no curl.
//! One image serves every mode, so the check asks the mode that the container was started with.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::time::Duration;

const TIME_LIMIT: Duration = Duration::from_secs(4);

/// Ask the mode that runs in this container whether it is well.
pub fn run() -> Result<(), String> {
    match address(&main_process(), |name| std::env::var(name).ok())? {
        Some(port) => ask(port),
        None => Ok(()),
    }
}

/// The arguments of `kf-worker` in the main process of this container (also behind
/// `docker run --init`, whose own process comes first). Empty outside a container.
fn main_process() -> Vec<String> {
    arguments_of_kf_worker(&std::fs::read("/proc/1/cmdline").unwrap_or_default())
}

fn arguments_of_kf_worker(command_line: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(command_line)
        .split_terminator('\0')
        .map(str::to_string)
        .skip_while(|arg| !arg.ends_with("kf-worker"))
        .skip(1)
        .collect()
}

/// The port of the mode: from its flag, else its variable, else its default. The reaper and the
/// agent open no port; that their process runs is all that can be seen from here, so look at the
/// reaper's reports in Redis (`kf:health:reaper:*`) as well.
fn address(args: &[String], variable: impl Fn(&str) -> Option<String>) -> Result<Option<u16>, String> {
    let (name, default) = match args.first().map(String::as_str) {
        Some("reaper" | "agent") => return Ok(None),
        Some("probe") => ("PROBE_PORT", "8090"),
        Some("triggers") => ("TRIGGERS_PORT", "8091"),
        _ => ("WORKER_HEALTH_PORT", "9090"),
    };
    let flag = args.iter().position(|arg| arg == "--port" || arg == "-p").and_then(|at| args.get(at + 1).cloned());
    let text = flag.or_else(|| variable(name)).unwrap_or_default();
    let text = if text.trim().is_empty() { default } else { text.trim() };
    text.parse().map(Some).map_err(|_| format!("{name} is not a port number: {text}"))
}

/// Ask `/healthz` on this port of this machine.
fn ask(port: u16) -> Result<(), String> {
    let status = first_line(port).map_err(|err| format!("Nothing answers on port {port}: {err}"))?;
    if status.split(' ').nth(1) == Some("200") {
        return Ok(());
    }
    Err(format!("The health address on port {port} answered: {status}"))
}

fn first_line(port: u16) -> std::io::Result<String> {
    let mut stream = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), TIME_LIMIT)?;
    stream.set_read_timeout(Some(TIME_LIMIT))?;
    stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut answer = String::new();
    stream.take(4096).read_to_string(&mut answer)?;
    Ok(answer.lines().next().unwrap_or_default().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(answer: &'static str) -> u16 {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.read(&mut [0; 1024]);
            let _ = stream.write_all(answer.as_bytes());
        });
        port
    }

    #[test]
    fn only_200_is_healthy() {
        assert_eq!(ask(server("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")), Ok(()));
        let err = ask(server("HTTP/1.1 503 Service Unavailable\r\n\r\n")).unwrap_err();
        assert!(err.contains("503"), "{err}");
        assert!(ask(server("")).is_err());
        let unused = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = unused.local_addr().unwrap().port();
        drop(unused);
        assert!(ask(port).unwrap_err().starts_with("Nothing answers"));
    }

    #[test]
    fn asks_the_mode_of_the_main_process() {
        let port = |line: &str, variable: Option<&str>| {
            address(&arguments_of_kf_worker(line.replace(' ', "\0").as_bytes()), |_| variable.map(str::to_string))
        };
        assert_eq!(port("/app/bin/kf-worker worker --with-reaper", None), Ok(Some(9090)));
        assert_eq!(port("/app/bin/kf-worker", Some("9191")), Ok(Some(9191)));
        assert_eq!(port("/app/bin/kf-worker probe --port 9000", Some("9191")), Ok(Some(9000)));
        assert_eq!(port("/sbin/docker-init -- /app/bin/kf-worker triggers", None), Ok(Some(8091)));
        assert_eq!(port("/app/bin/kf-worker reaper", None), Ok(None));
        assert_eq!(port("sleep 60", Some(" ")), Ok(Some(9090)));
        assert_eq!(port("", Some("http")), Err("WORKER_HEALTH_PORT is not a port number: http".to_string()));
    }
}
