//! Host tests for peer supplementary groups recorded on `AF_UNIX` sockets.

use alloc::vec::Vec;

use super::*;

fn groups(values: &[u32]) -> Vec<u32> {
    values.to_vec()
}

#[test]
fn socketpair_reports_the_configured_peer_groups() {
    let (left, right) = UnixSocket::pair(UnixSocketType::Stream);
    let first = Ucred {
        pid: 10,
        uid: 1000,
        gid: 1000,
    };
    let second = Ucred {
        pid: 11,
        uid: 2000,
        gid: 2000,
    };
    assert!(left.peer_groups().is_some());
    assert!(right.peer_groups().is_some());
    left.set_peer_identity(second, &groups(&[27, 44, 1000]));
    right.set_peer_identity(first, &groups(&[10, 20]));
    assert_eq!(left.peer_groups(), Some(groups(&[27, 44, 1000])));
    assert_eq!(right.peer_groups(), Some(groups(&[10, 20])));
    assert_eq!(left.peer_creds(), second);
    assert_eq!(right.peer_creds(), first);
}

#[test]
fn stream_connect_propagates_owner_and_sender_groups() {
    let name = UnixAddr::Abstract(b"net-groups-stream".to_vec());
    let listener = UnixSocket::new(UnixSocketType::Stream);
    listener.set_owner_groups(&[100, 200, 300]);
    listener.bind(name.clone()).unwrap();
    listener.listen(4).unwrap();

    let client = UnixSocket::new(UnixSocketType::Stream);
    let client_creds = Ucred {
        pid: 42,
        uid: 1000,
        gid: 1000,
    };
    client
        .connect_with_creds_and_groups(&name, client_creds, &[7, 8, 9])
        .unwrap();
    let server = listener.accept().unwrap().unwrap();

    assert_eq!(client.peer_groups(), Some(groups(&[100, 200, 300])));
    assert_eq!(server.peer_groups(), Some(groups(&[7, 8, 9])));
    assert_eq!(server.peer_creds(), client_creds);
}

#[test]
fn seqpacket_connect_propagates_groups() {
    let name = UnixAddr::Abstract(b"net-groups-seqpacket".to_vec());
    let listener = UnixSocket::new(UnixSocketType::Seqpacket);
    listener.set_owner_groups(&[55, 66]);
    listener.bind(name.clone()).unwrap();
    listener.listen(4).unwrap();

    let client = UnixSocket::new(UnixSocketType::Seqpacket);
    client
        .connect_with_creds_and_groups(&name, Ucred::default(), &[77, 88])
        .unwrap();
    let server = listener.accept().unwrap().unwrap();
    assert_eq!(client.peer_groups(), Some(groups(&[55, 66])));
    assert_eq!(server.peer_groups(), Some(groups(&[77, 88])));
}

#[test]
fn unknown_peer_identity_is_none() {
    let socket = UnixSocket::new(UnixSocketType::Stream);
    assert_eq!(socket.peer_groups(), None);

    // A datagram connect records peer credentials but not a peer identity for
    // SO_PEERGROUPS, matching Linux (ENOTCONN).
    let name = UnixAddr::Abstract(b"net-groups-dgram".to_vec());
    let server = UnixSocket::new(UnixSocketType::Datagram);
    server.set_owner_groups(&[1, 2]);
    server.bind(name.clone()).unwrap();
    let client = UnixSocket::new(UnixSocketType::Datagram);
    client.connect(&name).unwrap();
    assert_eq!(client.peer_groups(), None);
}
