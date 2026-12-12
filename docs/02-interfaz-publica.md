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
- `udp`: `UdpHeader` con validación de longitudes.
- `tcp`: `TcpHeader`, `TcpState`, `TcpEvent` y `TcpConnection`.
- `dhcp`: `DhcpMessage`, `DhcpHeader`, `DhcpOptions`, `DhcpMessageType`,
  `DhcpClient`, `DhcpClientState`, `DhcpEvent`, `DhcpLease`, el códec de
  opciones (tipo de mensaje, server id, IP pedida, máscara, router, DNS y
  lease) y las constantes de puertos/cookie.
- `stack`: `NetStack<D>`, `NetConfig`, `TcpAccepted`,
  `EPHEMERAL_PORT_START`/`END`, `UDP_RX_QUEUE_LEN`, `UDP_RX_QUEUE_BYTES`,
  `TCP_RX_QUEUE_BYTES`, `TCP_WINDOW`, `TCP_DEFAULT_MSS`, `TCP_MAX_MSS`,
  `TCP_INITIAL_SEQ`, `TCP_DEFAULT_BACKLOG`, `TCP_MAX_BACKLOG` y
  `tcp_checksum`. `NetStack` expone `poll`, `arp_resolve`, el API `udp_*` y el
  API `tcp_*`: cliente activo (`tcp_connect`), servidor pasivo
  (`tcp_listen`, `tcp_listen_with_backlog`, `tcp_accept`, `tcp_unlisten`) y
  datos/cierre compartidos (`tcp_send`, `tcp_recv`, `tcp_close`).
- `socket`: trait `Socket`, `SocketAddr`, `AddressFamily`, `SocketType` y
  `SocketTable` con descriptores desde 3.
- `netdev`: trait `NetDevice` y `NetdevFlags`.
- `loopback`: `LoopbackDevice` con MTU 65536, cola acotada y `set_up`.
- `netlink`: `NlMsgHeader`, `NlMsgFlags`, `NetlinkMessage`, `NlAttrHeader` y
  alineación.
