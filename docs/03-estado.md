# Estado

Detalle canónico: [`tecnica/06-tests-limites-seguridad.md`](tecnica/06-tests-limites-seguridad.md)
§11 y [`README.md`](README.md) (portal y estado).

- Parsers y builders de cabeceras: implementados y testeados.
- Checksum RFC 1071: implementado con vector conocido.
- Caché ARP: inserción, refresco, expiración y desalojo del más antiguo.
- IPv4: cabecera, checksum y detección de fragmentos; sin reensamblado.
- ICMP: echo reply a peticiones echo, sockets `SOCK_DGRAM` (ping con id y
  checksum del kernel) y `SOCK_RAW` (cabecera IP incluida, sin reescribir el
  payload), entrega de echo reply por id, loopback local para `127.0.0.0/8` y
  la IP propia, y errores type 3/11 entregados a TCP/UDP; otros tipos solo se
  entregan a `SOCK_RAW`. `ping_group_range` se expone en
  `/proc/sys/net/ipv4/ping_group_range`.
- UDP: cabecera, cola de 16 datagramas y 64 KiB por socket, puerto efímero o
  enlazado y validación de checksum con pseudo-cabecera en recepción. El envío
  deja el checksum a cero (permitido en IPv4).
- TCP: cliente activo y servidor pasivo fiables. El listener admite `SYN`,
  responde `SYN|ACK` con opción MSS y window scale si el cliente la ofreció,
  mantiene colas de pendientes/aceptadas acotadas por `backlog` y
  `tcp_accept` devuelve un handle efímero con `(remote_ip, remote_port)`. La
  conexión cubre handshake, datos, FIN/RST, `TIME_WAIT` (60 s), keepalive,
  retransmisión con RTT/RTO y backoff, temporizadores en `poll`, reensamblado
  OOO, ventana de recepción dinámica (64 KiB, tope 65535), respeto de la
  ventana del peer y `window scale` del peer (nuestro campo con shift 0),
  congestión Reno mínima, fast retransmit e ICMP unreachable; la cola de envío
  puede crecer con `SO_SNDBUF`. Sin SACK selectivo, SYN cookies, PMTU ni más de
  un MSS por envío.
- DHCP: códec de cabecera fija (236 bytes + magic cookie), opciones 58/59,
  máquina de estados `Init -> Selecting -> Requesting -> Bound`/`Renewing`/
  `Rebinding` con DISCOVER, OFFER, REQUEST, ACK, NAK, `renew(xid)`,
  `rebind(xid)` y timers T1/T2/expiry. Sin sockets ni relay/servidor; el
  cliente es lógica pura y `kernel` aplica la lease al arranque y en
  renovación/rebinding de runtime (`net/dhcp_runtime.rs`).
- `NetStack`: pipeline de recepción y transmisión sobre un `NetDevice`, con
  caché ARP propia, notificaciones de ARP y contadores de puerto.
- Sockets: `SocketTable` sigue siendo una tabla independiente; la pila no la
  usa. `kernel` conecta `NetStack` con descriptores propios
  (`kernel::net::{UdpSocket,TcpSocket,NetSocket}`).
- Netdevice: trait y flags; `LoopbackDevice` como implementación local. El
  driver real `virtio-net` vive en `kernel`.
- Loopback: cola en memoria funcional y entrega local para `127.0.0.0/8` y la
  IP propia (ICMP/UDP/TCP).
- `unix`: sockets `AF_UNIX` stream, datagram y seqpacket en `kernel-net` con
  registro global `Weak` de pathname y abstract (con `remove_registered_path` y `rename_registered_path` sincronizados con el VFS), canales/colas acotadas
  (64 KiB por stream, 128 datagramas/64 KiB por socket, 128 mensajes/64 KiB por
  dirección y conexión seqpacket con 64 KiB de mensaje máximo),
  `listen`/`accept` para stream y seqpacket, `send_to` con origen enlazado,
  `decode_addr` acepta pathname con NUL final o sin él usando todos los bytes
  de `sun_path` suministrados (Linux),
  metadatos `Ucred` por datagrama o mensaje seqpacket y
  `Arc<dyn Any + Send + Sync>` opacos para `SCM_RIGHTS` (un `Drop` en el
  kernel libera las referencias compartidas). Los streams adjuntan derechos y
  credenciales del emisor al primer byte y difieren el siguiente segmento con
  derechos; seqpacket conserva límites de mensaje y trunca al buffer del
  receptor; también guardan credenciales de propietario/peer para
  `SO_PEERCRED` (ceros si no se conocen). El wrapper de `kernel` añade
  opciones, no-bloqueo, duplicación/instalación de fds,
  `SO_PASSCRED`/`SCM_CREDENTIALS` y despierta a los waiters de
  `poll`/`epoll`/`NetRead` cuando una lectura drena capacidad de stream o
  seqpacket.
- netlink: bind por protocolo/puerto con autobind, `EADDRINUSE`, grupos
  `KOBJECT_UEVENT` 1 (kernel), 2 (udev) y combinación 3; `NETLINK_GENERIC`
  mínimo (solo controlador) acepta sockets, bind y membresías; cola acotada
  por socket (64 mensajes/64 KiB) con `Datagram` que guarda origen, grupo y
  credenciales; registro global `Weak` con poda; envío usuario-usuario
  unicast/multicast no bloqueante; `broadcast_uevent`/snapshot solo al grupo 1;
  `recv_message`/`peek_message` devuelven metadatos y `datagram_len`, y
  `peek_len` expone la sonda `MSG_PEEK|MSG_TRUNC`;
  `set_membership`/`groups_mask` implementan
  `NETLINK_ADD_MEMBERSHIP`/`DROP_MEMBERSHIP`/`LIST_MEMBERSHIPS` (la membresía
  pre-bind se conserva en autobind y el bind explícito la sustituye).
  `SOL_NETLINK` almacena `PKTINFO`, `BROADCAST_ERROR`, `NO_ENOBUFS`,
  `LISTEN_ALL_NSID`, `CAP_ACK`, `EXT_ACK` y `GET_STRICT_CHK` (las opciones
  desconocidas son `ENOPROTOOPT`); con `PKTINFO` `recvmsg` añade un cmsg
  `NETLINK_PKTINFO`. `KOBJECT_UEVENT` entrega payloads crudos. `ROUTE` usa el
  mismo motor y añade inventario/provider (`RouteSnapshot` con enlaces,
  direcciones, rutas y vecinos; `RouteProvider`, `set_route_provider`,
  `clear_route_provider`, `route_snapshot`), loopback por defecto (`lo`,
  ifindex 1, `ARPHRD_LOOPBACK`, `127.0.0.1/8`, `::1/128`, rutas de loopback y
  sin vecinos), enlace Ethernet físico en ifindex 2 con `ARPHRD_ETHER`
  (`RouteLink::ethernet` deja `kind` vacío y no emite `IFLA_INFO_KIND`),
  despacho de `RTM_GETLINK`/`GETADDR`/`GETROUTE`/`GETNEIGH` y mutaciones
  `RTM_NEWLINK`/`SETLINK` (enlace), `NEWADDR`/`DELADDR`, `NEWROUTE`/`DELROUTE`
  y `NEWNEIGH`/`DELNEIGH`, dumps con `NLM_F_MULTI` + `NLMSG_DONE` (sin ACK
  adicional), ACK/errores con `seq`/`pid` eco (si el primer header llega con
  `nlmsg_pid = 0`, el socket lo sustituye por el pid del emisor antes del
  despacho) y multicast de mutaciones a `RTNLGRP_LINK`,
  `RTNLGRP_IPV4_IFADDR`, `RTNLGRP_IPV6_IFADDR`, `RTNLGRP_IPV4_ROUTE`,
  `RTNLGRP_IPV6_ROUTE` y `RTNLGRP_NEIGH`. El despacho tolera padding de ceros
  tras el último mensaje y un último frame no alineado, como Linux (necesario
  para iproute2); un primer mensaje malformado sigue devolviendo `EINVAL`.
  `GENERIC` responde solo al dump del controlador con `NLMSG_DONE` vacío,
  `ENOENT` al buscar familias y `EOPNOTSUPP` a peticiones no soportadas (no
  expone familias). No hay tabla FIB mutable en `kernel-net` ni ACK extendido
  con TLVs.
- 220 tests de host: 134 unitarios por módulo (51 en netlink: 28 en
  `netlink/tests.rs`, 2 en `socket_tests.rs`, 2 en `generic_tests.rs` y 19 en
  `netlink/route/`; 20 en `unix.rs`, 9 en `unix/seqpacket.rs`, 2 en
  `unix/addr_tests.rs`, 4 en `unix/groups_tests.rs`, 4 en `icmp.rs`) y 86 de
  integración en `tests/` (`stack.rs`, `stack_icmp.rs`, `stack_ipv4.rs`,
  `tcp_stack.rs`, `tcp_stream.rs`, `tcp_server.rs`, `tcp_reliable.rs`,
  `dhcp.rs`).

## Validación vigente

- Host: `cargo test` del workspace, clippy para host y UEFI, y `cargo fmt`
  pasan sin errores.
- QEMU/OVMF: arranque final en ~28 s de pared (250ms kernel + 24.897s userspace); NetworkManager muestra `lo` y `eth0`
  como connected (externally); `ip a`, `ip route` y las pruebas HTTP/TCP contra
  `10.0.2.2` funcionan; validación post-instalación superada; `polkit.service` falla en el perfil
  `core` mínimo (falta `polkitd`), limitación conocida; el único `errno`
  observado es `enosys` (467), benigno.

## Limitaciones observadas y pendientes obligatorios

- `ping -c 1` funciona mediante `SOCK_DGRAM` (id/checksum del kernel) y
  `SOCK_RAW` con `CAP_NET_RAW`; `ping_group_range` se expone en
  `/proc/sys/net/ipv4/ping_group_range`. Faltan los errores ICMP completos
  (type 3/11 llegan a TCP/UDP y el resto de tipos solo a `SOCK_RAW`).
- El DNS externo no se puede verificar en el entorno de pruebas actual.
- LUKS y btrfs quedan fuera del MVP.
- La identidad ya es Kavrion (`uname` `0.1.0-kavrion`); systemd mantiene el aviso/taint `old-kernel` por el número 0.1.0 (menor que 5.14), benigno; polkit y las ACL de journal tienen limitaciones conocidas.
- Pendientes obligatorios del propietario (cerrados el 2026-12-17):
  identidad Kavrion, arranque ~28 s de pared e instalación completa de
  `xinstall` con validación post-instalación, confirmada en la ISO online final
  del 2026-12-20. La ISO live aún usa el kernel de compatibilidad Arch
  enmascarado con `quiet` (Kavrion no tiene ISO9660, SquashFS ni loop devices).
