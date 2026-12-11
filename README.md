# kernel-net — red de kernel

## Propósito

`kernel-net` contiene la pila IPv4 mínima y los ladrillos de red del kernel:
direcciones, checksum, cabeceras Ethernet/ARP/IPv4/UDP/TCP, caché ARP,
máquina de estados TCP, tabla de sockets, abstracción de netdevice, loopback,
cabeceras netlink y un núcleo de cliente DHCP. `NetStack<D>` conecta esas piezas
sobre un `NetDevice`: resuelve ARP, responde a ICMP echo, entrega datagramas
UDP y mantiene conexiones TCP activas y pasivas (`listen`/`accept`). El núcleo
DHCP es lógica pura: codifica/decodifica mensajes y consume OFFER/ACK sin
sockets ni temporizadores. El objetivo a medio plazo es una pila que permita a
`pacman` descargar y verificar paquetes.

La pila no depende del scheduler ni de hardware: el llamador la drena con
`poll` y el bloqueo vive en `kernel`, que la envuelve en el módulo `net`.

## Capa y dependencias

- Capa: servicios de red.
- Depende solo de `kernel-abi` (errno) y `kernel-core` (`KernelError`,
  `KernelResult`, `SpinLock`).
- Sin crates externos.
- `no_std` + `alloc` fuera de tests.
- Sin `unsafe`: el crate declara `#![forbid(unsafe_code)]`.
- Consumido por `kernel`, que reexporta el crate como `kernel::net_api`; el
  módulo local `kernel::net` añade la pila global y los sockets del ABI.

## Interfaz pública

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

## Estado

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
- netlink: solo cabecera, alineación y validación de longitudes; sin familias
  registradas.
- 106 tests de host: 49 unitarios por módulo y 57 de integración en `tests/`
  (`stack.rs`, `stack_ipv4.rs`, `tcp_stack.rs`, `tcp_server.rs`, `dhcp.rs`).

## Cómo probar

Desde la raíz del workspace:

```bash
cargo test -p kernel-net
cargo check -p kernel-net
```

`tests/` contiene los tests de integración de la pila con un `NetDevice` fake.
Los smokes de red de guest están en `kernel-tests/qemu/net-smoke.py` (UDP echo)
y `kernel-tests/qemu/tcp-smoke.py` (TCP echo), con QEMU user-mode networking y
un dispositivo virtio-net legacy.

## Próximos pasos

1. Retransmisión TCP con RTO/backoff, temporizadores, ventana dinámica y
   reensamblado de segmentos fuera de orden.
2. Cablear `listen`/`accept` en `kernel` (syscalls, `FdObject::Socket`,
   wait queues) sobre el API no bloqueante de este crate.
3. Checksum UDP de salida y reensamblado de fragmentos IPv4.
4. Aplicación de DHCP al arranque, temporizadores de descubrimiento/renovación
   y DNS; el códec y la máquina de estados ya viven aquí.
5. IPv6 fuera de v1 y netlink con `KOBJECT_UEVENT`/`ROUTE`.
6. Fuzzing de los parsers ARP/IPv4/TCP/DHCP y del demultiplexado de la pila.

## Documentación

- [`docs/README.md`](docs/README.md): índice y estado.
- [`docs/tecnica.md`](docs/tecnica.md): diseño por capas, formatos, API de la
  pila y limitaciones.
- [`docs/estructura.md`](docs/estructura.md): árbol, responsabilidades y dónde
  añadir un protocolo o un driver.

## Licencia

Doble licencia: GPL-3.0-or-later o comercial Kavrion - X - Xscriptor. Copyright (C) 2026 Kavrion - X - Xscriptor <x@xscriptor.com>. Ver `LICENSE`, `LICENSE-GPL-3.0` y `COMMERCIAL.md`.

## Workspace

Este repositorio forma parte del workspace de kernel. Los crates cruzan a otros
repos con dependencias `path` hermanas (`../kernel-*`); para construir hay que
tener el workspace completo.
