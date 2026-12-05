//! Minimal, zero-dependency HTTP/1.1 server for the `sig-ci` local Web UI.

use crate::cli::{BenchArgs, DiffArgs, GateArgs, ReplayArgs, UiArgs, ValidateArgs};
use crate::runner::{benchmark, diff, gate, replay, validate};
use anyhow::{Context, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;

const INDEX_HTML: &str = include_str!("assets/index.html");
const STYLES_CSS: &str = include_str!("assets/styles.css");
const APP_JS: &str = include_str!("assets/app.js");

const MAX_BODY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Serialize)]
struct ApiError {
    error: String,
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
}

/// Binds the local TCP listener and serves UI assets and JSON API endpoints.
pub fn serve(args: &UiArgs) -> Result<()> {
    let addr = format!("{}:{}", args.host, args.port);
    let listener = TcpListener::bind(&addr)
        .with_context(|| format!("failed to bind sig-ci Web UI server on {addr}"))?;

    let url = format!("http://{addr}");
    println!("sig-ci Web UI listening at {url}");
    println!("Press Ctrl+C to stop. All CLI subcommands remain available.");

    if !args.no_open {
        open_browser(&url);
    }

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if let Err(err) = handle_connection(stream) {
                    eprintln!("ui request error: {err}");
                }
            }
            Err(err) => eprintln!("ui accept error: {err}"),
        }
    }

    Ok(())
}

fn open_browser(url: &str) {
    #[cfg(target_os = "windows")]
    let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();

    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();

    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(url).spawn();
}

fn handle_connection(mut stream: TcpStream) -> Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");

    let mut content_length = 0usize;
    loop {
        let mut header = String::new();
        let bytes = reader.read_line(&mut header)?;
        if bytes == 0 || header == "\r\n" || header == "\n" {
            break;
        }
        if let Some((name, val)) = header.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = val.trim().parse::<usize>().unwrap_or(0);
        }
    }

    if content_length > MAX_BODY_BYTES {
        let resp = build_json_error(413, "Request payload too large");
        stream.write_all(&resp)?;
        return Ok(());
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    let response = dispatch_request(method, path, &body);
    stream.write_all(&response)?;
    stream.flush()?;
    Ok(())
}

/// Dispatches an HTTP method, path, and request body into a raw HTTP/1.1 response.
pub fn dispatch_request(method: &str, path: &str, body: &[u8]) -> Vec<u8> {
    let clean_path = path.split('?').next().unwrap_or(path);

    match (method, clean_path) {
        ("GET", "/") | ("GET", "/index.html") => {
            build_response(200, "OK", "text/html; charset=utf-8", INDEX_HTML.as_bytes())
        }
        ("GET", "/styles.css") => {
            build_response(200, "OK", "text/css; charset=utf-8", STYLES_CSS.as_bytes())
        }
        ("GET", "/app.js") => build_response(
            200,
            "OK",
            "application/javascript; charset=utf-8",
            APP_JS.as_bytes(),
        ),
        ("GET", "/api/health") => build_json_response(
            200,
            "OK",
            &HealthResponse {
                status: "ok",
                version: env!("CARGO_PKG_VERSION"),
            },
        ),
        ("POST", "/api/validate") => {
            run_json_endpoint::<ValidateArgs, _, _>(body, validate::execute_validate)
        }
        ("POST", "/api/replay") => {
            run_json_endpoint::<ReplayArgs, _, _>(body, replay::execute_replay)
        }
        ("POST", "/api/diff") => run_json_endpoint::<DiffArgs, _, _>(body, diff::execute_diff),
        ("POST", "/api/gate") => run_json_endpoint::<GateArgs, _, _>(body, gate::execute_gate),
        ("POST", "/api/bench") => {
            run_json_endpoint::<BenchArgs, _, _>(body, benchmark::execute_bench)
        }
        _ => build_json_error(404, "Route not found"),
    }
}

fn run_json_endpoint<Req, Res, F>(body: &[u8], runner: F) -> Vec<u8>
where
    Req: DeserializeOwned,
    Res: Serialize,
    F: FnOnce(&Req) -> std::result::Result<Res, crate::error::SigCiError>,
{
    let req: Req = match serde_json::from_slice(body) {
        Ok(parsed) => parsed,
        Err(err) => return build_json_error(400, &format!("Invalid JSON payload: {err}")),
    };

    match runner(&req) {
        Ok(summary) => build_json_response(200, "OK", &summary),
        Err(err) => build_json_error(400, &err.to_string()),
    }
}

fn build_json_response<T: Serialize>(status: u16, reason: &str, payload: &T) -> Vec<u8> {
    match serde_json::to_vec(payload) {
        Ok(bytes) => build_response(status, reason, "application/json; charset=utf-8", &bytes),
        Err(err) => build_json_error(500, &format!("Failed to serialize response: {err}")),
    }
}

fn build_json_error(status: u16, message: &str) -> Vec<u8> {
    let reason = match status {
        400 => "Bad Request",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    let bytes = serde_json::to_vec(&ApiError {
        error: message.to_string(),
    })
    .unwrap_or_else(|_| br#"{"error":"internal error"}"#.to_vec());
    build_response(status, reason, "application/json; charset=utf-8", &bytes)
}

fn build_response(status: u16, reason: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut response = Vec::with_capacity(header.len() + body.len());
    response.extend_from_slice(header.as_bytes());
    response.extend_from_slice(body);
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dispatch_serves_html_and_health() {
        let html_resp = String::from_utf8(dispatch_request("GET", "/", b"")).unwrap();
        assert!(html_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(html_resp.contains("sig-ci"));

        let health_resp = String::from_utf8(dispatch_request("GET", "/api/health", b"")).unwrap();
        assert!(health_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(health_resp.contains(r#""status":"ok""#));
    }

    #[test]
    fn test_dispatch_validate_and_error_handling() {
        let ok_resp = String::from_utf8(dispatch_request(
            "POST",
            "/api/validate",
            br#"{"rules":"rules","require_attack_tags":true}"#,
        ))
        .unwrap();
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(ok_resp.contains("sigma_rules"));

        let bad_resp =
            String::from_utf8(dispatch_request("POST", "/api/validate", b"{not-json")).unwrap();
        assert!(bad_resp.starts_with("HTTP/1.1 400 Bad Request"));
        assert!(bad_resp.contains("Invalid JSON payload"));
    }

    #[test]
    fn test_dispatch_404_on_unknown_route() {
        let resp = String::from_utf8(dispatch_request("GET", "/unknown", b"")).unwrap();
        assert!(resp.starts_with("HTTP/1.1 404 Not Found"));
    }
}
