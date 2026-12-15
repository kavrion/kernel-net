//! Host tests for `sockaddr_un` decoding and unterminated pathnames.

use alloc::string::String;
use alloc::vec::Vec;

use super::*;

#[test]
fn sockaddr_un_accepts_unterminated_pathnames() {
    let name = b"/run/kernel-net-test-unterminated.sock";
    let mut raw = Vec::from(AF_UNIX.to_ne_bytes());
    raw.extend_from_slice(name);
    let expected = core::str::from_utf8(name).unwrap();
    assert_eq!(
        decode_addr(&raw).unwrap(),
        UnixAddr::Path(String::from(expected))
    );

    // Without a terminator the whole supplied sun_path is the name.
    let full = alloc::vec![b'a'; UNIX_PATH_MAX];
    let mut raw = Vec::from(AF_UNIX.to_ne_bytes());
    raw.extend_from_slice(&full);
    assert_eq!(raw.len(), SOCKADDR_UN_LEN);
    assert_eq!(
        decode_addr(&raw).unwrap(),
        UnixAddr::Path(String::from(core::str::from_utf8(&full).unwrap()))
    );

    // An embedded NUL still ends the pathname before trailing bytes.
    let mut raw = Vec::from(AF_UNIX.to_ne_bytes());
    raw.extend_from_slice(b"abc\0ignored");
    assert_eq!(
        decode_addr(&raw).unwrap(),
        UnixAddr::Path(String::from("abc"))
    );
}

#[test]
fn unterminated_pathname_bind_and_connect() {
    let stream_name = b"/run/kernel-net-test-unterminated-stream.sock";
    let mut raw = Vec::from(AF_UNIX.to_ne_bytes());
    raw.extend_from_slice(stream_name);
    let name = decode_addr(&raw).unwrap();
    let server = UnixSocket::new(UnixSocketType::Stream);
    server.bind(name.clone()).unwrap();
    server.listen(2).unwrap();
    let client = UnixSocket::new(UnixSocketType::Stream);
    client.connect(&name).unwrap();
    let accepted = server.accept().unwrap().expect("queued connection");
    client.send(b"no-nul").unwrap();
    let mut buffer = [0u8; 6];
    assert_eq!(accepted.recv(&mut buffer).unwrap(), Some(6));
    assert_eq!(&buffer, b"no-nul");

    let datagram_name = b"/run/kernel-net-test-unterminated-dgram.sock";
    let mut raw = Vec::from(AF_UNIX.to_ne_bytes());
    raw.extend_from_slice(datagram_name);
    let name = decode_addr(&raw).unwrap();
    let server = UnixSocket::new(UnixSocketType::Datagram);
    server.bind(name.clone()).unwrap();
    let client = UnixSocket::new(UnixSocketType::Datagram);
    client.connect(&name).unwrap();
    client.send(b"dgram").unwrap();
    let mut buffer = [0u8; 5];
    assert_eq!(server.recv(&mut buffer).unwrap(), Some(5));
    assert_eq!(&buffer, b"dgram");
}
