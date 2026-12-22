# Interfaz pública

Detalle canónico: [`tecnica/01-arquitectura-formatos.md`](tecnica/01-arquitectura-formatos.md)
§3-§4, [`tecnica/02-ethernet-arp-ipv4.md`](tecnica/02-ethernet-arp-ipv4.md) §5-§6,
[`tecnica/03-udp-tcp.md`](tecnica/03-udp-tcp.md) §7,
[`tecnica/04-stack-dhcp.md`](tecnica/04-stack-dhcp.md) §8 y
[`tecnica/05-sockets-netdev-netlink.md`](tecnica/05-sockets-netdev-netlink.md) §9-§10.

- `addr`: `Ipv4Addr` y `MacAddr` con `parse`, `FromStr`, `Display`, octetos,
  conversión a `u32` y predicados (`is_loopback`, `is_broadcast`,
  `is_multicast`, `is_unicast`, `is_local`).
- `checksum`: `internet_checksum`, `verify_checksum`, `carry_fold`.
- `ethernet`: `EthernetHeader` (`parse`, `write_to`, `build`), EtherTypes y
  `ETH_MIN_FRAME_LEN`.
- `arp`: `ArpPacket`, `ArpOperation`, `ArpEntry` y `ArpCache` con timeout y
  capacidad.
- `ipv4`: `Ipv4Header` (`parse`, `write_to`, `compute_checksum`),
  `verify_header_checksum`, protocolos y detección de fragmentos.
- `icmp`: `IcmpHeader`, `ICMP_ECHO_REQUEST`, `ICMP_ECHO_REPLY`,
  `ICMP_HEADER_LEN`, `build_echo`, `refresh_checksum` y `prepare_ping_message`
  (reescritura de id/checksum de ping sockets).
- `udp`: `UdpHeader` con validación de longitudes.
- `tcp`: `TcpHeader`, `TcpState`, `TcpEvent` y `TcpConnection`.
- `dhcp`: `DhcpMessage`, `DhcpHeader`, `DhcpOptions`, `DhcpMessageType`,
  `DhcpClient`, `DhcpClientState`, `DhcpEvent`, `DhcpLease`, el códec de
  opciones (tipo de mensaje, server id, IP pedida, máscara, router, DNS y
  lease) y las constantes de puertos/cookie.
- `stack`: `NetStack<D>`, `NetConfig`, `TcpAccepted`,
  `EPHEMERAL_PORT_START`/`END`, `UDP_RX_QUEUE_LEN`, `UDP_RX_QUEUE_BYTES`,
  `TCP_RX_QUEUE_BYTES`, `TCP_WINDOW`, `TCP_DEFAULT_MSS`, `TCP_MAX_MSS`,
  `TCP_INITIAL_SEQ`, `TCP_DEFAULT_BACKLOG`, `TCP_MAX_BACKLOG`, `IcmpKind`,
  `ICMP_RX_QUEUE_LEN`, `ICMP_RX_QUEUE_BYTES` y `tcp_checksum`. `NetStack`
  expone `poll`, `arp_resolve`, el API `icmp_*` (`icmp_open`, `icmp_close`,
  `icmp_bind`, `icmp_send`, `icmp_recv`, `icmp_readable`), el API `udp_*` y el
  API `tcp_*`: cliente activo (`tcp_connect`), servidor pasivo
  (`tcp_listen`, `tcp_listen_with_backlog`, `tcp_accept`, `tcp_unlisten`) y
  datos/cierre compartidos (`tcp_send`, `tcp_recv`, `tcp_close`).
- `socket`: trait `Socket`, `SocketAddr`, `AddressFamily`, `SocketType` y
  `SocketTable` con descriptores desde 3.
- `netdev`: trait `NetDevice` y `NetdevFlags`.
- `loopback`: `LoopbackDevice` con MTU 65536, cola acotada y `set_up`.
- `unix`: `AF_UNIX`, `UnixAddr` (`Path`/`Abstract`), `UnixSocketType`
  (`Stream`/`Datagram`/`Seqpacket`), `UnixSocket`, `UnixRights`
  (`Arc<dyn Any + Send + Sync>` opaco para `SCM_RIGHTS`), `UnixReceived`,
  `decode_addr`/`encode_addr`/`remove_registered_path`, `SOCKADDR_UN_LEN`,
  `UNIX_PATH_MAX`, `UNIX_STREAM_CAPACITY`, `UNIX_DATAGRAM_MAX`,
  `UNIX_DATAGRAM_SIZE`, `UNIX_SEQPACKET_MAX_MESSAGES`,
  `UNIX_SEQPACKET_CAPACITY`, `UNIX_SEQPACKET_MAX_MESSAGE` y
  `UNIX_MAX_BACKLOG`. `UnixSocket` expone `new`, `pair`, `kind`,
  `nonblock`/`set_nonblock`, `bind`, `connect`/`connect_with_creds`, `listen`,
  `accept`, `send`, `send_to`, `recv`, `recv_from`, `peek`, `shutdown`,
  `local_addr`/`peer_addr`, `is_connected`/`is_listening`,
  `readable`/`writable`/`hangup`, `set_owner_creds`/`set_owner_groups`/
  `set_peer_creds`/`set_peer_identity`/`peer_creds`/`peer_groups`,
  `connect_with_creds_and_groups`, las variantes con credenciales `send_with_creds`,
  `send_to_with_creds`, `recv_from_with_creds`, las variantes con derechos
  `send_with_creds_rights`, `send_to_with_creds_rights` y
  `recv_with_metadata` (devuelve `UnixReceived` con origen, `Ucred`, derechos,
  longitud y truncado). Los datagramas guardan `Ucred` y derechos por mensaje;
  los streams adjuntan credenciales y derechos al primer byte y difieren el
  siguiente segmento con derechos para no perderlos. `SOCK_SEQPACKET` es
  orientado a conexión como stream (`bind`/`listen`/`connect`/`accept`,
  pathname o abstract) pero conserva límites de mensaje con una cola acotada
  por conexión y dirección (128 mensajes/64 KiB, máximo 64 KiB por mensaje),
  trunca al buffer del receptor y guarda `Ucred`/derechos por mensaje.
- `netlink`: `NlMsgHeader`, `NlMsgFlags`, `NetlinkMessage`, `NlAttrHeader`,
  `NetlinkProtocol` (`Route`, `KobjectUevent`, `Generic`), `NetlinkSocketType`,
  `NetlinkSocket`, `NetlinkOptions`, `NetlinkReceived` (incluye
  `datagram_len`), `broadcast_uevent`, `encode_sockaddr_nl`/
  `decode_sockaddr_nl`, `SOCKADDR_NL_LEN`, `MAX_QUEUED_MESSAGES`,
  `MAX_QUEUED_BYTES`, `KOBJECT_UEVENT_KERNEL_GROUP`,
  `KOBJECT_UEVENT_UDEV_GROUP`, `KOBJECT_UEVENT_GROUPS` y constantes
  `SOL_NETLINK` (`NETLINK_ADD_MEMBERSHIP`, `DROP_MEMBERSHIP`, `PKTINFO`,
  `BROADCAST_ERROR`, `NO_ENOBUFS`, `LISTEN_ALL_NSID`, `LIST_MEMBERSHIPS`,
  `CAP_ACK`, `EXT_ACK`, `GET_STRICT_CHK`). `NetlinkSocket` expone `new`,
  `protocol`, `socket_type`, `bind`, `local_addr`, `nonblock`/`set_nonblock`,
  `send_message`, `push_event`, `recv_message`/`peek_message`/`recv`,
  `peek_len`, `set_membership`, `groups_mask`, `set_option_flag`/`option_flag`
  (opción desconocida `ENOPROTOOPT`), `pktinfo`, `readable`, `writable`,
  `overflow_count` y `queued_messages`. Para `NETLINK_ROUTE`: `IfInfoMsg`,
  `IfAddrMsg`, `RtMsg`, `NdMsg`, `RouteLink`, `RouteAddr`, `RouteEntry`,
  `RouteNeighbor`, `RouteIp`, `RouteSnapshot`, `RouteProvider`,
  `set_route_provider`, `clear_route_provider`, `route_snapshot`,
  `broadcast_route_link`, `broadcast_route_addr`, `broadcast_route_entry`,
  `broadcast_route_neighbor` y constantes `RTM_*`, `RTA_*`, `NDA_*`, `NUD_*`,
  `RTN_*`, `RTPROT_*`, `RT_TABLE_*`, `IFLA_*`, `IFA_*`, `IFF_*`, `IF_OPER_*`,
  `RT_SCOPE_*`, `RTNLGRP_*`, `AF_*`, `ARPHRD_*`. El despacho `NETLINK_ROUTE`
  tolera padding de ceros tras el último mensaje y un último frame no alineado,
  como Linux (necesario para iproute2), pero un primer mensaje malformado es
  `EINVAL`; si el primer `nlmsghdr` llega con `nlmsg_pid = 0`, `NETLINK_ROUTE`
  y `NETLINK_GENERIC` lo sustituyen por el pid del emisor para que ACK y
  errores lo reflejen. `RouteLink::ethernet` deja `kind` vacío y no emite
  `IFLA_LINKINFO`/`IFLA_INFO_KIND`; el inventario sitúa `lo` en ifindex 1
  (`ARPHRD_LOOPBACK`) y la Ethernet física en ifindex 2 (`ARPHRD_ETHER`).
