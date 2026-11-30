#![forbid(unsafe_code)]
//! Loopback TCP relay for E1 internal Docker network (TK-ENV-008, ADR-0003).
//!
//! Usage: maz-relay --listen 127.0.0.1:<port> --upstream <host>:<port>
//! Listens exclusively on loopback (127.0.0.1 / [::1]) and pumps bytes bidirectionally
//! with zero GIL overhead and zero `unsafe`.

use std::env;
use std::io;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

fn is_loopback_addr(addr: &str) -> Result<SocketAddr, String> {
    let parsed: SocketAddr = addr.parse().map_err(|e| format!("invalid listen address {addr:?}: {e}"))?;
    if !parsed.ip().is_loopback() {
        return Err(format!("listen address {addr:?} must be loopback (TK-ENV-008)"));
    }
    Ok(parsed)
}

fn relay_pair(mut client: TcpStream, upstream_addr: &str) {
    let upstream = match TcpStream::connect_timeout(
        &match upstream_addr.parse() {
            Ok(a) => a,
            Err(_) => return,
        },
        Duration::from_secs(10),
    ) {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut c_read = match client.try_clone() { Ok(s) => s, Err(_) => return };
    let mut u_write = match upstream.try_clone() { Ok(s) => s, Err(_) => return };
    let mut u_read = upstream;

    let forward = thread::spawn(move || {
        let _ = io::copy(&mut c_read, &mut u_write);
        let _ = u_write.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut u_read, &mut client);
    let _ = client.shutdown(Shutdown::Write);
    let _ = forward.join();
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut listen: Option<String> = None;
    let mut upstream: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" if i + 1 < args.len() => { listen = Some(args[i + 1].clone()); i += 2; }
            "--upstream" if i + 1 < args.len() => { upstream = Some(args[i + 1].clone()); i += 2; }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }
    let listen_addr = match listen.as_deref().map(is_loopback_addr) {
        Some(Ok(a)) => a,
        Some(Err(e)) => { eprintln!("{e}"); std::process::exit(2); }
        None => { eprintln!("usage: maz-relay --listen 127.0.0.1:PORT --upstream HOST:PORT"); std::process::exit(2); }
    };
    let upstream_addr = match upstream {
        Some(u) => u,
        None => { eprintln!("missing --upstream"); std::process::exit(2); }
    };
    let listener = match TcpListener::bind(listen_addr) {
        Ok(l) => l,
        Err(e) => { eprintln!("bind failed: {e}"); std::process::exit(1); }
    };
    for incoming in listener.incoming() {
        if let Ok(client) = incoming {
            let target = upstream_addr.clone();
            thread::spawn(move || relay_pair(client, &target));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn refuses_non_loopback_listen_address() {
        assert!(is_loopback_addr("0.0.0.0:8080").is_err());
        assert!(is_loopback_addr("127.0.0.1:0").is_ok());
    }

    #[test]
    fn relays_bytes_bidirectionally_on_loopback() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_handle = thread::spawn(move || {
            let (mut s, _) = echo_listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).unwrap();
            s.write_all(&buf[..n]).unwrap();
        });

        let relay_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();
        let target = echo_addr.to_string();
        let relay_handle = thread::spawn(move || {
            let (client, _) = relay_listener.accept().unwrap();
            relay_pair(client, &target);
        });

        let mut client = TcpStream::connect(relay_addr).unwrap();
        client.write_all(b"ping-maz-relay").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert_eq!(resp, "ping-maz-relay");

        echo_handle.join().unwrap();
        relay_handle.join().unwrap();
    }
}
