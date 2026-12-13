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
- netlink: cola acotada por socket (64 mensajes/64 KiB), multicast al grupo
  kernel 1, registro de suscriptores `Weak`, `push_event`/`broadcast_uevent` y
  `recv` no bloqueante; `KOBJECT_UEVENT` entrega payloads crudos. `ROUTE` sigue
  discard-only y no hay productor hotplug.
- 139 tests de host: 82 unitarios por módulo (incluye `netlink/tests.rs`) y
  57 de integración en `tests/` (`stack.rs`, `stack_ipv4.rs`, `tcp_stack.rs`,
  `tcp_server.rs`, `dhcp.rs`).
