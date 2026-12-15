# Estado

Detalle canónico: [`tecnica/06-tests-limites-seguridad.md`](tecnica/06-tests-limites-seguridad.md)
§11 y [`README.md`](README.md) (portal y estado).

- Parsers y builders de cabeceras: implementados y testeados.
- Checksum RFC 1071: implementado con vector conocido.
- Caché ARP: inserción, refresco, expiración y desalojo del más antiguo.
- IPv4: cabecera, checksum y detección de fragmentos; sin reensamblado.
- ICMP: echo reply a peticiones echo; sin mensajes de error ni otros tipos.
- UDP: cabecera, cola de 16 datagramas y 64 KiB por socket, puerto efímero o
  enlazado y validación de checksum con pseudo-cabecera en recepción. El envío
  deja el checksum a cero (permitido en IPv4).
- TCP: cliente activo y servidor pasivo. El listener admite `SYN`, responde
  `SYN|ACK` con opción MSS, mantiene una cola de pendientes y una cola de
  aceptación acotadas por `backlog`, y `tcp_accept` devuelve un handle efímero
  con `(remote_ip, remote_port)`. Los handles no colisionan con puertos
  cliente ni listeners y comparten el puerto de escucha en la cabecera. Hay
  datos, FIN/RST y checksum con pseudo-cabecera, pero no retransmisión,
  estimación de RTT, ventana dinámica ni reensamblado de segmentos fuera de
  orden; un segmento fuera de orden se reconoce para pedir retransmisión.
- DHCP: códec de cabecera fija (236 bytes + magic cookie), opciones y
  máquina de estados `Init -> Selecting -> Requesting -> Bound` con DISCOVER,
  OFFER, REQUEST, ACK y NAK. Sin sockets, temporizadores, renovación ni
  rebinding; la aplicación de la lease al arranque es responsabilidad de
  `kernel`.
- `NetStack`: pipeline de recepción y transmisión sobre un `NetDevice`, con
  caché ARP propia, notificaciones de ARP y contadores de puerto.
- Sockets: `SocketTable` sigue siendo una tabla independiente; la pila no la
  usa. `kernel` conecta `NetStack` con descriptores propios
  (`kernel::net::{UdpSocket,TcpSocket,NetSocket}`).
- Netdevice: trait y flags; `LoopbackDevice` como implementación local. El
  driver real `virtio-net` vive en `kernel`.
- Loopback: cola en memoria funcional; no inyecta en IPv4/ICMP.
- `unix`: sockets `AF_UNIX` stream, datagram y seqpacket en `kernel-net` con
  registro global `Weak` de pathname y abstract, canales/colas acotadas
  (64 KiB por stream, 128 datagramas/64 KiB por socket, 128 mensajes/64 KiB por
  dirección y conexión seqpacket con 64 KiB de mensaje máximo),
  `listen`/`accept` para stream y seqpacket, `send_to` con origen enlazado,
  `decode_addr` acepta pathname con NUL final o sin él usando todos los bytes
  de `sun_path` suministrados (Linux),
  metadatos `Ucred` por datagrama o mensaje seqpacket y
  `Arc<dyn Any + Send + Sync>` opacos para `SCM_RIGHTS` (un `Drop` en el
  kernel libera los duplicados ocultos). Los streams adjuntan derechos y
  credenciales del emisor al primer byte y difieren el siguiente segmento con
  derechos; seqpacket conserva límites de mensaje y trunca al buffer del
  receptor; también guardan credenciales de propietario/peer para
  `SO_PEERCRED` (ceros si no se conocen). El wrapper de `kernel` añade
  opciones, no-bloqueo, duplicación/instalación de fds,
  `SO_PASSCRED`/`SCM_CREDENTIALS` y despierta a los waiters de
  `poll`/`epoll`/`NetRead` cuando una lectura drena capacidad de stream o
  seqpacket.
- netlink: bind por protocolo/puerto con autobind, `EADDRINUSE`, grupos
  `KOBJECT_UEVENT` 1 (kernel), 2 (udev) y combinación 3; cola acotada por socket
  (64 mensajes/64 KiB) con `Datagram` que guarda origen, grupo y credenciales;
  registro global `Weak` con poda; envío usuario-usuario unicast/multicast no
  bloqueante; `broadcast_uevent`/snapshot solo al grupo 1; `recv_message`
  devuelve metadatos y `peek_len` expone la sonda `MSG_PEEK|MSG_TRUNC`;
  `set_membership`/`groups_mask` implementan
  `NETLINK_ADD_MEMBERSHIP`/`DROP_MEMBERSHIP`/`LIST_MEMBERSHIPS` (la membresía
  pre-bind se conserva en autobind y el bind explícito la sustituye).
  `KOBJECT_UEVENT` entrega payloads crudos. `ROUTE` usa el mismo motor y añade
  inventario/provider (`RouteSnapshot`, `RouteProvider`, `set_route_provider`,
  `clear_route_provider`, `route_snapshot`), loopback por defecto, despacho de
  `RTM_GETLINK`/`GETADDR`/`GETROUTE`/`NEWLINK`/`SETLINK`/`NEWADDR`/`DELADDR`
  con validación `nlmsghdr`, ACK/errores y hotplug multicast
  (`broadcast_route_link`, `broadcast_route_addr`) a `RTNLGRP_LINK`,
  `RTNLGRP_IPV4_IFADDR` y `RTNLGRP_IPV6_IFADDR`; no modela rutas ni
  `NETLINK_PKTINFO`.
- 175 tests de host: 118 unitarios por módulo (28 en `netlink/tests.rs`, 15 en
  `netlink/route/`, 9 en `unix/seqpacket.rs` y 2 en `unix/addr_tests.rs`) y
  57 de integración en `tests/` (`stack.rs`,
  `stack_ipv4.rs`, `tcp_stack.rs`, `tcp_server.rs`, `dhcp.rs`).
