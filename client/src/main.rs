//! `root`: the client for a host's root actor (README.md; ticket 0298).
//!
//! ```text
//! root --host NAME [--ca FILE|public] [--server-name DNS] [--pin SHA256]
//!      --key FILE --as KEYNAME [--connect ADDR:PORT] COMMAND...
//! root keygen FILE          a new ed25519 key in FILE (0600); prints its public key
//! root pubkey FILE          the public key of the key in FILE
//! root fingerprint CERT     the sha256 of a PEM certificate, as --pin takes it
//! ```
//!
//! It speaks TLS only, and trusts the server's certificate in one of two ways:
//! - **by CA:** it chains to a root in --ca (a PEM file, or `public`: the Mozilla
//!   roots built in, Let's Encrypt's among them) and names --server-name
//!   (default: --host), checked as a browser would;
//! - **by pin:** its sha256 is --pin.
//!
//! With neither, it verifies by the public CAs. With both, either passes: the bridge
//! while a host moves from a pinned certificate to a CA's (0325). There is no way to
//! accept any certificate, and no fallback to plain TCP. It answers root's
//! challenge by signing `root-auth-v1\n<host>\n<sha256>\n<nonce>` with its key
//! (64 hex of seed in FILE), where <sha256> is the hash of the certificate the server
//! presented, which root signs against its own: a relay presents another certificate,
//! so its client's signature is refused. Then it sends COMMAND and prints the answer.
//! It exits 0 on an `ok` answer, 1 on an `err` one, 2 on a usage or connection error.
//!
//! --host is the host's name as root knows it (its `host` setting); it is also
//! where it connects, on port 7900, unless --connect says otherwise. Each
//! option also reads from the environment: ROOT_HOST, ROOT_CA, ROOT_SERVER_NAME,
//! ROOT_PIN, ROOT_KEY, ROOT_AS, ROOT_CONNECT.

// rustls' ring provider is deprecated for lacking post-quantum key exchange; it's
// kept because aws-lc-rs needs a C toolchain in every build (README: threats).
#![allow(deprecated)]

use ed25519_dalek::{Signer, SigningKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme, StreamOwned};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

const PORT: u16 = 7900;
const CONTEXT: &str = "root-auth-v1";
const TIMEOUT: Duration = Duration::from_secs(15);

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match run(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("root: {}", e);
            2
        }
    };
    std::process::exit(code);
}

fn run(args: &[String]) -> Result<i32, String> {
    match args.first().map(String::as_str) {
        Some("keygen") => keygen(args.get(1).ok_or("usage: root keygen FILE")?).map(|()| 0),
        Some("pubkey") => {
            println!("{}", hex(&load_key(args.get(1).ok_or("usage: root pubkey FILE")?)?.verifying_key().to_bytes()));
            Ok(0)
        }
        Some("fingerprint") => {
            let path = args.get(1).ok_or("usage: root fingerprint CERT")?;
            let pem = std::fs::read_to_string(path).map_err(|e| format!("{}: {}", path, e))?;
            println!("{}", hex(&Sha256::digest(cert_der(&pem)?)));
            Ok(0)
        }
        Some("-h" | "--help") | None => {
            eprintln!("usage: root --host NAME [--ca FILE|public] [--server-name DNS] [--pin SHA256] --key FILE --as KEYNAME [--connect ADDR:PORT] COMMAND...\n       root keygen FILE | root pubkey FILE | root fingerprint CERT");
            Ok(2)
        }
        _ => ask(args),
    }
}

/// Connect, authenticate, send one command, print the answer.
fn ask(args: &[String]) -> Result<i32, String> {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let (mut host, mut pin, mut key, mut name, mut connect) =
        (env("ROOT_HOST"), env("ROOT_PIN"), env("ROOT_KEY"), env("ROOT_AS"), env("ROOT_CONNECT"));
    let (mut ca, mut server_name) = (env("ROOT_CA"), env("ROOT_SERVER_NAME"));
    let mut rest = args;
    while let [flag, value, more @ ..] = rest {
        let slot = match flag.as_str() {
            "--host" => &mut host,
            "--pin" => &mut pin,
            "--ca" => &mut ca,
            "--server-name" => &mut server_name,
            "--key" => &mut key,
            "--as" => &mut name,
            "--connect" => &mut connect,
            _ => break,
        };
        *slot = Some(value.clone());
        rest = more;
    }
    if rest.is_empty() {
        return Err(String::from("no command (status, list, logs, start NAME, stop NAME)"));
    }
    let host = host.ok_or("--host NAME (or ROOT_HOST)")?;
    let pin = pin.map(|p| p.to_ascii_lowercase());
    if let Some(p) = &pin {
        if p.len() != 64 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(String::from("--pin is the certificate's sha256: 64 hex"));
        }
    }
    // by CA when asked, or when there's no pin to go by
    let ca = match (ca, &pin) {
        (Some(ca), _) => Some(ca_verifier(&ca)?),
        (None, None) => Some(ca_verifier("public")?),
        (None, Some(_)) => None,
    };
    let key = load_key(&key.ok_or("--key FILE (or ROOT_KEY)")?)?;
    let name = name.ok_or("--as KEYNAME (or ROOT_AS)")?;
    let addr = connect.unwrap_or_else(|| format!("{}:{}", host, PORT));
    let command = rest.join(" ");
    if command.contains('\n') {
        return Err(String::from("a command is one line"));
    }

    let config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous() // a custom verifier: the pin or the CA decides (Trust)
        .with_custom_certificate_verifier(Arc::new(Trust { pin, ca }))
        .with_no_client_auth();
    let server_name = server_name.unwrap_or_else(|| host.clone());
    let server = ServerName::try_from(server_name.clone())
        .map_err(|_| format!("--server-name {}: not a host name", server_name))?;
    let conn = ClientConnection::new(Arc::new(config), server).map_err(|e| e.to_string())?;
    let sock_addr = addr.to_socket_addrs().map_err(|e| format!("{}: {}", addr, e))?.next().ok_or(format!("{}: no address", addr))?;
    let tcp = TcpStream::connect_timeout(&sock_addr, TIMEOUT).map_err(|e| format!("{}: {}", addr, e))?;
    tcp.set_read_timeout(Some(TIMEOUT)).ok();
    tcp.set_write_timeout(Some(TIMEOUT)).ok();
    let mut tls = BufReader::new(StreamOwned::new(conn, tcp));

    let challenge = read_line(&mut tls)?;
    let nonce = match challenge.split_whitespace().collect::<Vec<_>>().as_slice() {
        ["root", "1", "challenge", n] if n.len() == 64 => n.to_string(),
        _ => return answer(&challenge),
    };
    // over the certificate the server presented (the handshake is done: the challenge came
    // through it), which root signs against its own
    let presented = tls
        .get_ref()
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| hex(&Sha256::digest(c.as_ref())))
        .ok_or("the server presented no certificate")?;
    let signature = key.sign(format!("{}\n{}\n{}\n{}", CONTEXT, host, presented, nonce).as_bytes());
    write_line(&mut tls, &format!("auth {} {}", name, hex(&signature.to_bytes())))?;
    let authed = read_line(&mut tls)?;
    if !authed.starts_with("ok ") {
        return answer(&authed);
    }
    write_line(&mut tls, &command)?;
    let first = read_line(&mut tls)?;
    // list and logs: "ok N", then N lines
    let more = match (rest[0].as_str(), first.split_whitespace().collect::<Vec<_>>().as_slice()) {
        ("list" | "logs", ["ok", n]) => n.parse::<usize>().unwrap_or(0),
        _ => 0,
    };
    let mut out = first;
    for _ in 0..more {
        out.push('\n');
        out.push_str(&read_line(&mut tls)?);
    }
    let _ = tls.get_mut().conn.send_close_notify();
    let _ = tls.get_mut().flush();
    answer(&out)
}

fn answer(text: &str) -> Result<i32, String> {
    println!("{}", text);
    Ok(if text.starts_with("ok") { 0 } else { 1 })
}

fn read_line<R: Read>(r: &mut BufReader<R>) -> Result<String, String> {
    let mut line = String::new();
    match r.read_line(&mut line) {
        Ok(0) => Err(String::from("the connection closed")),
        Ok(_) => Ok(line.trim_end().to_string()),
        Err(e) => Err(format!("read: {}", e)),
    }
}

fn write_line<S: Read + Write>(w: &mut BufReader<S>, line: &str) -> Result<(), String> {
    let s = w.get_mut();
    s.write_all(format!("{}\n", line).as_bytes()).and_then(|()| s.flush()).map_err(|e| format!("write: {}", e))
}

/// Decides whether the server's certificate is trusted: its DER hashes to the pin, or
/// it chains to a trusted CA and names the server (webpki, as a browser checks it);
/// either, when both are given. The handshake's signatures are still checked, against
/// that certificate's key, with the provider's algorithms, so only the holder of its
/// private key passes.
#[derive(Debug)]
struct Trust {
    pin: Option<String>,
    ca: Option<Arc<WebPkiServerVerifier>>,
}

impl ServerCertVerifier for Trust {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if self.pin.as_ref().is_some_and(|p| hex(&Sha256::digest(end_entity.as_ref())) == *p) {
            return Ok(ServerCertVerified::assertion());
        }
        let unpinned = || rustls::Error::General(String::from("the server's certificate doesn't match the pin"));
        match &self.ca {
            Some(ca) => ca.verify_server_cert(end_entity, intermediates, server_name, ocsp, now).map_err(|e| {
                if self.pin.is_some() {
                    rustls::Error::General(format!("the server's certificate doesn't match the pin, and by CA: {}", e))
                } else {
                    e
                }
            }),
            None => Err(unpinned()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, dss, &algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, dss, &algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

/// The CA verifier for --ca: `public` is the Mozilla roots built in (webpki-roots), else
/// the roots in a PEM file.
fn ca_verifier(ca: &str) -> Result<Arc<WebPkiServerVerifier>, String> {
    let mut roots = RootCertStore::empty();
    if ca == "public" {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    } else {
        let pem = std::fs::read_to_string(ca).map_err(|e| format!("--ca {}: {}", ca, e))?;
        for der in certs_der(&pem) {
            roots.add(CertificateDer::from(der)).map_err(|e| format!("--ca {}: {}", ca, e))?;
        }
        if roots.is_empty() {
            return Err(format!("--ca {}: no certificate in it", ca));
        }
    }
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(rustls::crypto::ring::default_provider()))
        .build()
        .map_err(|e| e.to_string())
}

/// A new key: 32 random bytes from the OS, written as 64 hex, readable only by its owner.
fn keygen(path: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut seed)).map_err(|e| format!("/dev/urandom: {}", e))?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {}", path, e))?;
    writeln!(f, "{}", hex(&seed)).map_err(|e| format!("{}: {}", path, e))?;
    println!("{}", hex(&SigningKey::from_bytes(&seed).verifying_key().to_bytes()));
    Ok(())
}

fn load_key(path: &str) -> Result<SigningKey, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {}", path, e))?;
    let seed = unhex(text.trim()).filter(|b| b.len() == 32).ok_or(format!("{}: not a key (64 hex)", path))?;
    let mut b = [0u8; 32];
    b.copy_from_slice(&seed);
    Ok(SigningKey::from_bytes(&b))
}

/// The DER of the first certificate in a PEM file.
fn cert_der(pem: &str) -> Result<Vec<u8>, String> {
    certs_der(pem).into_iter().next().ok_or_else(|| String::from("no certificate in it"))
}

/// The DER of every whole certificate in a PEM file, in order.
fn certs_der(pem: &str) -> Vec<Vec<u8>> {
    let (begin, end) = ("-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----");
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(i) = rest.find(begin) {
        let body = &rest[i + begin.len()..];
        let Some(j) = body.find(end) else { break };
        out.extend(base64_decode(&body[..j]));
        rest = &body[j + end.len()..];
    }
    out
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
        acc = (acc << 6) | val(c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}
