//! Minimal end-to-end BTP exchange over a loopback transport.
//!
//! Run with: `cargo run --example echo`
//!
//! Or from the workspace root: `cargo run --bin btpctl -- echo`.

use btp::frame::Status;
use btp::proto::{Client, HandlerFn, Server};
use btp::transport::Loopback;

fn main() {
    let (client_transport, server_transport) = Loopback::pair();

    let handler: HandlerFn = Box::new(|path: &str| match path {
        "/" => Ok(("text/markdown".to_string(), b"# Hello from BTP\n".to_vec())),
        "/about" => Ok((
            "text/plain".to_string(),
            b"BTP is the post-quantum web.".to_vec(),
        )),
        _ => Err(Status::NotFound),
    });

    let server = Server::new(server_transport, handler);
    let handle = std::thread::spawn(move || {
        // Serve twice so the client can make two requests.
        server.serve_once().unwrap();
        server.serve_once().unwrap();
    });

    let client = Client::new(client_transport);

    let r1 = client.get("/", None).unwrap();
    println!("/      => {:?} {} bytes", r1.status, r1.body.len());
    println!("{}", String::from_utf8_lossy(&r1.body));

    let r2 = client.get("/about", None).unwrap();
    println!("/about => {:?} {} bytes", r2.status, r2.body.len());
    println!("{}", String::from_utf8_lossy(&r2.body));

    handle.join().unwrap();
}
