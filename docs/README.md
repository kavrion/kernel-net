# kernel-net — documentación

Esta carpeta documenta `kernel-net`, la pila IPv4 y los módulos de red del
kernel: direcciones, checksum, cabeceras Ethernet/ARP/IPv4/UDP/TCP, caché ARP,
máquina de estados TCP (cliente y servidor pasivo), `NetStack<D>`, tabla de
sockets, trait de netdevice, loopback, `AF_UNIX`, cabeceras/socket netlink y el
códec/estado del cliente DHCP. El índice no repite el diseño de las páginas de `tecnica/` ni el
árbol de `estructura.md`; sirve para localizar el módulo, la sección y la prueba
de cada cambio.

## Qué es esta carpeta y cómo usarla

`docs/` separa tres responsabilidades:

- `tecnica.md`: índice de las páginas técnicas y regla de lectura.
- `tecnica/`: arquitectura/formatos, Ethernet/ARP/IPv4, UDP/TCP, pila/DHCP,
  sockets/netdevice/netlink y tests/límites/seguridad.
- `estructura.md`: organización de `src/`, mapa de módulos, dónde añadir
  protocolos, sockets o tests y qué no debe entrar.
- `README.md` (este archivo): portal de navegación y mapa por tareas.

Rutas de lectura recomendadas:

| Perfil | Orden |
|---|---|
| Consumir la API desde `kernel` | [`01-proposito.md`](01-proposito.md) → [`tecnica/01-arquitectura-formatos.md`](tecnica/01-arquitectura-formatos.md) §1-§2 → módulo concreto |
| Añadir un protocolo | `estructura.md` §4 «Un protocolo nuevo» → [`tecnica/02-ethernet-arp-ipv4.md`](tecnica/02-ethernet-arp-ipv4.md) §5-§6, [`tecnica/03-udp-tcp.md`](tecnica/03-udp-tcp.md) §7 y [`tecnica/04-stack-dhcp.md`](tecnica/04-stack-dhcp.md) §8 |
| Trabajar en UDP o TCP | [`tecnica/03-udp-tcp.md`](tecnica/03-udp-tcp.md) §7 y [`tecnica/04-stack-dhcp.md`](tecnica/04-stack-dhcp.md) §8 «Pila IPv4» → `../src/stack.rs` y `../src/stack/tcp/` |
| Añadir o cambiar DHCP | [`tecnica/04-stack-dhcp.md#85-cliente-dhcp`](tecnica/04-stack-dhcp.md#85-cliente-dhcp) §8.5 → `../src/dhcp.rs`, `../tests/dhcp.rs` |
| Integrar un driver de red | `estructura.md` §4 «Un `NetDevice` nuevo» → [`tecnica/05-sockets-netdev-netlink.md`](tecnica/05-sockets-netdev-netlink.md) §9 |
| Revisar límites | [`tecnica/06-tests-limites-seguridad.md`](tecnica/06-tests-limites-seguridad.md) §12 → `estructura.md` «Qué no debe entrar» |

Convenciones: documentación en español; identificadores y comentarios técnicos
en inglés; `#![forbid(unsafe_code)]`; sin crates externos ni estado global
mutable.

## Inventario de documentos

| Documento | Propósito | Contenido | Cuándo usarlo | Secciones clave |
|---|---|---|---|---|
| [`../README.md`](../README.md) | Índice del repositorio | Enlaces a las páginas de `docs/` | Primera lectura | Enlaces |
| [`tecnica.md`](tecnica.md) | Índice técnico | Tabla de páginas, regla de lectura y navegación | Para elegir la página del tema | Tabla de páginas |
| [`tecnica/01-arquitectura-formatos.md`](tecnica/01-arquitectura-formatos.md) | Arquitectura y base | Arquitectura, módulos, direcciones y checksum | Antes de tocar un parser o una dirección | §1-§4 |
| [`tecnica/02-ethernet-arp-ipv4.md`](tecnica/02-ethernet-arp-ipv4.md) | Enlace y red | Ethernet, ARP, caché ARP, IPv4 e ICMP | Antes de cambiar el enlace o IPv4 | §5-§6 |
| [`tecnica/03-udp-tcp.md`](tecnica/03-udp-tcp.md) | Transporte | Cabeceras UDP/TCP y máquina de estados | Antes de tocar un estado o un checksum de transporte | §7 |
| [`tecnica/04-stack-dhcp.md`](tecnica/04-stack-dhcp.md) | Pila y DHCP | `poll`, ARP, UDP, TCP cliente/servidor y cliente DHCP | Antes de cambiar la API de `NetStack` o DHCP | §8 |
| [`tecnica/05-sockets-netdev-netlink.md`](tecnica/05-sockets-netdev-netlink.md) | Interfaces | Sockets, `NetDevice`, loopback, integración con `kernel` y netlink | Antes de añadir un `NetDevice` o una familia netlink | §9-§10 |
| [`tecnica/06-tests-limites-seguridad.md`](tecnica/06-tests-limites-seguridad.md) | Calidad | Tests, limitaciones, dependencias y seguridad | Antes de añadir tests o revisar límites | §11-§13 |
| [`estructura.md`](estructura.md) | Organización del crate | Árbol, responsabilidad por archivo, mapa de módulos, dónde añadir código, tests y qué no debe entrar | Antes de añadir un módulo o un test | Árbol, Mapa de módulos, Dónde añadir código nuevo, Qué no debe entrar, Límites y convenciones |
| `README.md` | Portal de navegación | Inventario, tareas, módulos, contratos, tests y deuda | Para orientarse rápido | Este documento |

Referencias primarias fuera de `docs/`:
[`../src/lib.rs`](../src/lib.rs) (módulos y re-exports),
[`../Cargo.toml`](../Cargo.toml) (dependencias) y los módulos de `../src/`.

## Páginas del README raíz

El README raíz es un índice breve. El contenido que alojaba está en:

| Página | Contenido |
|---|---|
| [`01-proposito.md`](01-proposito.md) | Propósito, alcance y capa de dependencias. |
| [`02-interfaz-publica.md`](02-interfaz-publica.md) | API pública por módulo y constantes de la pila. |
| [`03-estado.md`](03-estado.md) | Estado de cada protocolo y de la pila. |
| [`04-build-y-testing.md`](04-build-y-testing.md) | Comandos de test y smokes de red. |
| [`05-roadmap.md`](05-roadmap.md) | Próximos pasos de UDP/fragmentos, netlink/FIB, fuzzing y límites de v1 (DNS/TLS/HTTP en userland, IPv6 fuera). |
| [`06-licencia-y-referencias.md`](06-licencia-y-referencias.md) | Documentación relacionada, licencia y workspace. |

## Mapa orientado a tareas

| Quiero... | Documento y sección | Código | Verificación |
|---|---|---|---|
| Añadir un protocolo (IGMP, ...) | `estructura.md` «Un protocolo nuevo» | `../src/ipv4.rs` (constantes y despacho); módulo nuevo `src/<protocolo>.rs` | Tests del módulo y de la pila; `cargo test -p kernel-net` |
| Cambiar checksum UDP/TCP | [`tecnica/01-arquitectura-formatos.md`](tecnica/01-arquitectura-formatos.md) §4 y [`tecnica/03-udp-tcp.md`](tecnica/03-udp-tcp.md) §7 | `../src/checksum.rs`, `../src/udp.rs`, `../src/stack.rs`, `../src/stack/tcp.rs` | `checksum::tests`, `udp::tests`, `tests/tcp_stack.rs` |
| Parsear una cabecera IPv4 | [`tecnica/02-ethernet-arp-ipv4.md`](tecnica/02-ethernet-arp-ipv4.md) §6 | `../src/ipv4.rs` (`Ipv4Header::parse`, `verify_header_checksum`) | `ipv4::tests` |
| Detectar o reensamblar fragmentos | [`tecnica/02-ethernet-arp-ipv4.md`](tecnica/02-ethernet-arp-ipv4.md) §6 | `../src/ipv4.rs` (`is_fragment`); la pila descarta fragmentos | `ipv4::tests`, `tests/stack_ipv4.rs` |
| Implementar o cambiar ARP | [`tecnica/02-ethernet-arp-ipv4.md`](tecnica/02-ethernet-arp-ipv4.md) §5 y [`tecnica/04-stack-dhcp.md`](tecnica/04-stack-dhcp.md) §8.1 | `../src/arp.rs`, `../src/stack.rs` (`arp_resolve`, `send_arp_request`) | `arp::tests`, `tests/stack.rs` |
| Entender `NetStack` o `poll` | [`tecnica/04-stack-dhcp.md#81-poll-reloj-y-arp`](tecnica/04-stack-dhcp.md#81-poll-reloj-y-arp) §8 | `../src/stack.rs` (`NetStack`, `NetConfig`, `poll`) | `tests/stack.rs`, `tests/stack_ipv4.rs` |
| Trabajar en TCP (cliente o servidor) | [`tecnica/03-udp-tcp.md`](tecnica/03-udp-tcp.md) §7, [`tecnica/04-stack-dhcp.md`](tecnica/04-stack-dhcp.md) §8.3-§8.4 | `../src/tcp.rs`, `../src/stack/tcp.rs`, `../src/stack/tcp/{segment,server}.rs` | `tcp::tests`, `tests/tcp_stack.rs`, `tests/tcp_stream.rs`, `tests/tcp_server.rs` |
| Añadir o cambiar UDP | [`tecnica/03-udp-tcp.md`](tecnica/03-udp-tcp.md) §7 y [`tecnica/04-stack-dhcp.md#82-udp`](tecnica/04-stack-dhcp.md#82-udp) §8.2 | `../src/udp.rs`, `../src/stack.rs` (`udp_*`) | `udp::tests`, `tests/stack.rs` |
| Integrar un `NetDevice` real | `estructura.md` «Un `NetDevice` nuevo» | `../src/netdev.rs` (`NetDevice`); el driver se compone en `kernel` | `netdev::tests`; smokes `net`/`tcp` |
| Añadir una familia netlink | `estructura.md` «Una familia netlink» | `../src/netlink.rs` | `netlink::tests` |
| Añadir flags de interfaz | [`tecnica/05-sockets-netdev-netlink.md`](tecnica/05-sockets-netdev-netlink.md) §9 | `../src/netdev.rs` (`NetdevFlags`) | `netdev::tests` |
| Parsear IPv4 o MAC | [`tecnica/01-arquitectura-formatos.md#3-direcciones`](tecnica/01-arquitectura-formatos.md#3-direcciones) §3 | `../src/addr.rs` (`Ipv4Addr`, `MacAddr`) | `addr::tests` |
| Entender la máquina de estados TCP | [`tecnica/03-udp-tcp.md`](tecnica/03-udp-tcp.md) §7 | `../src/tcp.rs` (`TcpState`, `TcpEvent`, `TcpConnection`) | `tcp::tests` |
| Añadir fuzzing de parsers | `estructura.md` «Dónde van los tests» | Parsers de `../src/arp.rs`, `ipv4.rs`, `tcp.rs` | Infraestructura del workspace; no hay fuzz local todavía |

## Mapa de módulos

| Módulo | Archivo | Responsabilidad | API pública principal | Tests host |
|---|---|---|---|---:|
| `addr` | [`addr.rs`](../src/addr.rs) | Direcciones IPv4 y MAC: parseo estricto, formato y clasificación | `Ipv4Addr`, `MacAddr` | 5 |
| `checksum` | [`checksum.rs`](../src/checksum.rs) | Checksum de Internet RFC 1071 y plegado de acarreos | `internet_checksum`, `verify_checksum`, `carry_fold` | 4 |
| `ethernet` | [`ethernet.rs`](../src/ethernet.rs) | Cabecera Ethernet II de 14 bytes, EtherTypes y build/parse | `EthernetHeader`, `ETHERTYPE_ARP`, `ETHERTYPE_IPV4` | 3 |
| `arp` | [`arp.rs`](../src/arp.rs) | Paquete ARP Ethernet/IPv4 y caché acotada con expiración | `ArpPacket`, `ArpOperation`, `ArpEntry`, `ArpCache` | 6 |
| `ipv4` | [`ipv4.rs`](../src/ipv4.rs) | Cabecera IPv4, longitudes, checksum y detección de fragmentos | `Ipv4Header`, `IPPROTO_ICMP`, `IPPROTO_TCP`, `IPPROTO_UDP` | 6 |
| `icmp` | [`icmp.rs`](../src/icmp.rs) | Cabecera ICMP echo, checksum y preparación de mensajes de ping socket | `IcmpHeader`, `ICMP_ECHO_REQUEST`, `ICMP_ECHO_REPLY`, `build_echo`, `refresh_checksum`, `prepare_ping_message` | 4 |
| `udp` | [`udp.rs`](../src/udp.rs) | Cabecera UDP de 8 bytes y validación de longitudes | `UdpHeader` | 3 |
| `tcp` | [`tcp.rs`](../src/tcp.rs) | Cabecera TCP, estados/eventos y contenedor de conexión | `TcpHeader`, `TcpState`, `TcpEvent`, `TcpConnection` | 8 |
| `dhcp` | [`dhcp.rs`](../src/dhcp.rs) | Códec BOOTP/DHCP, opciones 58/59, estados con renovación/rebinding y timers T1/T2 | `DhcpMessage`, `DhcpOptions`, `DhcpClient`, `DhcpLease`, `DhcpEvent`, `DhcpTimers` | 16 (integración) |
| `stack` | [`stack.rs`](../src/stack.rs), [`stack/icmp.rs`](../src/stack/icmp.rs) | Pila IPv4 sobre `NetDevice`: ARP con reloj real y reintentos, ICMP echo/errores y ping/raw, loopback local, UDP, TCP fiable, temporizadores en `poll` y snapshot/contadores | `NetStack`, `NetConfig`, `TcpAccepted`, `TcpConnectionInfo`, `NetStats`, `IcmpKind`, `icmp_*`, `udp_*`, `tcp_*`, constantes de cola, MSS y backlog | 67 (integración) |
| `stack/tcp` | [`stack/tcp.rs`](../src/stack/tcp.rs) | Estado por conexión, demultiplexado, handshake, datos, FIN/RST/`TIME_WAIT`, ventana del peer y `window scale`, transición de estados y errores | `TcpConnectionState` interno, `tcp_checksum` | incluidos en `tcp_stack` |
| `stack/tcp/state` | [`stack/tcp/state/mod.rs`](../src/stack/tcp/state/mod.rs), [`receive.rs`](../src/stack/tcp/state/receive.rs), [`send.rs`](../src/stack/tcp/state/send.rs) | Cola de envío/retransmisión, RTT/RTO, congestión, ventana y keepalive; cola de recepción con reensamblado OOO; `prepare_active/passive` | `KeepaliveConfig`, `TcpConnectionState` | incluidos en `tcp_reliable`/`tcp_stream` |
| `stack/tcp/icmp_error` | [`stack/tcp/icmp_error.rs`](../src/stack/tcp/icmp_error.rs) | Entrega de ICMP unreachable/time exceeded a conexiones TCP y errores UDP | `handle_icmp_error` interno | incluidos en `tcp_reliable` |
| `stack/tcp/server` | [`stack/tcp/server.rs`](../src/stack/tcp/server.rs) | Listeners, `SYN_RECEIVED`, opciones de SYN|ACK, retransmisión de SYN|ACK, colas de pendientes/aceptadas y handles efímeros | `TcpAccepted`, `TCP_DEFAULT_BACKLOG`, `TCP_MAX_BACKLOG` | incluidos en `tcp_server` |
| `stack/tcp/segment` | [`stack/tcp/segment.rs`](../src/stack/tcp/segment.rs) | Constructores de segmento, opciones MSS/window scale, checksum y comparación de secuencias | `tcp_checksum` | incluidos en `tcp_stack`/`tcp_reliable` |
| `socket` | [`socket.rs`](../src/socket.rs) | Trait `Socket`, direcciones y tabla de descriptores | `Socket`, `SocketAddr`, `AddressFamily`, `SocketType`, `SocketTable` | 3 |
| `netdev` | [`netdev.rs`](../src/netdev.rs) | Contrato de interfaz de red y flags `IFF_*` | `NetDevice`, `NetdevFlags` | 1 |
| `loopback` | [`loopback.rs`](../src/loopback.rs) | Interfaz `lo` en memoria con cola acotada | `LoopbackDevice` | 5 |
| `unix` | [`unix.rs`](../src/unix.rs), [`unix/seqpacket.rs`](../src/unix/seqpacket.rs), [`unix/addr_tests.rs`](../src/unix/addr_tests.rs), [`unix/groups_tests.rs`](../src/unix/groups_tests.rs) | Sockets locales stream/datagram/seqpacket, pathname/abstract (con o sin NUL final), colas acotadas, límites de mensaje seqpacket y credenciales/derechos/grupos suplementarios por segmento o mensaje | `UnixAddr`, `UnixSocket`, `UnixSocketType`, `UnixReceived`, `send_with_creds`, `recv_from_with_creds`, `peer_groups`, `connect_with_creds_and_groups` | 35 |
| `netlink` | [`netlink.rs`](../src/netlink.rs), [`netlink/socket.rs`](../src/netlink/socket.rs), [`netlink/queue.rs`](../src/netlink/queue.rs), [`netlink/options.rs`](../src/netlink/options.rs), [`netlink/generic.rs`](../src/netlink/generic.rs), [`netlink/route/`](../src/netlink/route/), [`netlink/tests.rs`](../src/netlink/tests.rs), [`netlink/socket_tests.rs`](../src/netlink/socket_tests.rs), [`netlink/generic_tests.rs`](../src/netlink/generic_tests.rs) | Cabeceras/atributos y `sockaddr_nl`; socket con cola acotada, registro `Weak` por protocolo/pid, grupos, envío unicast/multicast, membresía y opciones booleanas `SOL_NETLINK`, `PKTINFO`, `broadcast_uevent` al grupo 1, `NETLINK_ROUTE` de laboratorio (inventario/provider de enlaces, direcciones, rutas y vecinos, dumps GETLINK/GETADDR/GETROUTE/GETNEIGH, mutaciones NEW/SET de enlace y NEW/DEL de dirección/ruta/vecino, ACK/DONE con `nlmsg_pid` del emisor cuando el header llega a 0, hotplug multicast, tolerancia a padding final como Linux, Ethernet sin `IFLA_INFO_KIND`) y `NETLINK_GENERIC` mínimo (solo controlador) | `NetlinkSocket`, `NetlinkReceived`, `NetlinkOptions`, `NlMsgHeader`, `NlMsgFlags`, `NlAttrHeader`, `NetlinkProtocol`, `broadcast_uevent`, `KOBJECT_UEVENT_*`, `NETLINK_*`, `set_membership`, `groups_mask`, `RouteSnapshot`, `RouteProvider`, `RouteLink`, `RouteAddr`, `RouteEntry`, `RouteNeighbor`, `RouteIp`, `set_route_provider`, `clear_route_provider`, `broadcast_route_link`, `broadcast_route_addr`, `broadcast_route_entry`, `broadcast_route_neighbor`, `IfInfoMsg`, `IfAddrMsg`, `RtMsg`, `NdMsg` | 51 |
| `tests/tcp_stream.rs` | `../tests/tcp_stream.rs` | Flujo TCP mayor que la cola RX (1 MiB+), ventana anunciada decreciente, ACK de bytes fuera de ventana sin avanzar `rcv_nxt`, ACK de actualización de ventana al drenar, `MSG_PEEK` sin consumir y datos en `FinWait1` tras cierre local | `TCP_WINDOW`, `TCP_RX_QUEUE_BYTES`, `tcp_recv`, `tcp_peek` | 3 |
| `tests/tcp_reliable.rs` | `../tests/tcp_reliable.rs` | Retransmisión SYN/datos/FIN con RTO/backoff y timeout, ventana del peer y reapertura, ventana cero, OOO, `TIME_WAIT`, `RST`, keepalive, ICMP unreachable, window scale y fast retransmit | `poll_at`, `tcp_take_error`, `tcp_set_keepalive` | 12 |

Total actual: **220 tests de host** (134 unitarios y 86 de integración en
`tests/`).

## Contratos con el kernel y reglas de dependencia

Dependencias del crate:

```text
kernel-net -> kernel-abi   (Errno, Ucred)
           -> kernel-core  (KernelError, KernelResult, SpinLock)
```

Contratos que no deben romperse:

- `NetStack<D>` es genérica sobre `NetDevice` y no conoce procesos ni
  syscalls. `poll` drena el dispositivo sin bloquear y devuelve si procesó
  alguna trama; el llamador decide cuándo repetir y cómo despertar waiters.
- `NetConfig` es estática (`ip`, `prefix_len`, `gateway`, `dns`). La pila no
  negocia configuración ni tiene rutas múltiples; el cliente DHCP es lógica
  pura que produce estado/lease, y `kernel` la aplica en el arranque y en la
  renovación/rebinding de runtime (`net/dhcp_runtime.rs`).
- `Socket` es object-safe y usa `&self`; cada implementación sincroniza sus
  colas. `SocketTable` reparte descriptores desde `FIRST_DYNAMIC_FD = 3`,
  capacidad por defecto 1024 y errores `EMFILE`/`EBADF`. La pila no usa esta
  tabla: `kernel` mantiene sus propios puertos y descriptores.
- `NetDevice` expone nombre, MAC, MTU, flags, `send` y `recv`; los métodos de
  envío/recepción devuelven `NotSupported` por defecto para no romper
  implementaciones existentes.
- Los parsers trabajan sobre buffers del llamador, validan longitudes antes de
  cortar y devuelven `InvalidArgument`, `Corrupted` o `NotSupported` según el
  caso.
- Los campos de red van en big-endian; netlink es little-endian.
- Los únicos estados globales de este crate son el registro de sockets netlink
  (`Weak` con poda en `Drop` y en cada operación) y el inventario rtnetlink con
  su provider opcional (protegido por `SpinLock`; `clear_route_provider` lo
  reinicia); `NetStack`, `SocketTable` y el resto de tablas las posee el
  llamador. `kernel` publica la pila global protegida por `SpinLock`.
- Los ticks de `ArpCache` son abstractos; `NetStack` los incrementa en cada
  `poll`. La pila no genera tráfico ARP por sí sola: solo al resolver un
  siguiente salto.
- `tcp_listen`/`tcp_accept` son no bloqueantes: el listener encola handshakes
  completados y `tcp_accept` devuelve `TcpAccepted { handle, remote_ip,
  remote_port }` o `None`. El handle es un puerto efímero interno distinto del
  puerto de escucha; no colisiona con sockets cliente ni listeners. Las colas
  de pendientes y aceptadas se acotan con `backlog` (máximo
  `TCP_MAX_BACKLOG`); al llenarse se rechaza el `SYN` con RST|ACK.
- `dhcp` es puro: no abre sockets, no arma temporizadores y no toca
  `NetConfig`. `DhcpClient` consume payloads UDP de 68→67 y devuelve
  `DhcpEvent`; solo conserva el primer router y el primer DNS de las opciones.

Integración con `kernel`:

- `kernel` reexporta el crate como `kernel::net_api`; además, el módulo local
  `kernel::net` contiene la pila global, los sockets UDP/TCP y el `poll` que
  drena la NIC desde los hooks.
- El bloqueo, las wait queues, las syscalls y la traducción de `poll`
  pertenecen a `kernel`; aquí se expone la API no bloqueante y
  `udp_readable`/`tcp_readable`/`tcp_writable`.
- `kernel/src/virtio_net.rs` y `kernel/src/e1000e.rs` implementan `NetDevice`
  sobre virtio-net legacy y e1000e; `kernel/src/net.rs` construye
  `NetStack<Nic>` (enum que despacha a ambos) con la configuración DHCP o
  estática de QEMU user-mode. virtio-net tiene prioridad; e1000e es el
  fallback cuando no hay virtio.
- La pila expone `listen`/`accept` no bloqueantes y TCP fiable con
  retransmisión/RTO, temporizadores en `poll`, reensamblado OOO, ventana de
  recepción dinámica (64 KiB/65535), respeto y `window scale` del peer
  (nuestro campo se anuncia con shift 0), congestión mínima, keepalive,
  `TIME_WAIT` y fast retransmit. `kernel` cablea `listen`/`accept`/`accept4` y
  `Pending::NetAccept`; el cliente DHCP con renovación/rebinding y timers vive
  aquí como lógica pura y su runtime (`net/dhcp_runtime.rs`) está en `kernel`.

Reglas de dependencia:

- Prohibido depender de `kernel`, `kernel-drivers`, `kernel-fs`, `kernel-gfx`,
  `kernel-user` o `kernel-tools`.
- Sin drivers, MMIO, PCI, DMA, interrupciones ni acceso a hardware.
- Sin números de syscall, tablas errno ni structs ABI de usuario; eso vive en
  `kernel-abi`.
- Sin procesos, scheduler, señales, wait queues ni bloqueo; eso vive en
  `kernel`.
- `addr` y `checksum` son la base; `socket`/`netdev`/`loopback` no deben
  importar `stack`/`tcp`/`udp` para evitar acoplar transporte y descriptor.

## Tests host y smokes QEMU

Comandos locales:

```bash
cargo test -p kernel-net
cargo check -p kernel-net
```

Cobertura de host: parseo y formato de direcciones, checksum RFC 1071,
Ethernet/ARP, IPv4 y fragmentos, UDP, estados TCP, tabla de sockets, flags de
netdevice, loopback, cabeceras netlink, pila ARP/UDP/ICMP, cliente y servidor
TCP con un `NetDevice` fake (`tests/support`), códec/estado DHCP sin red y
rtnetlink de laboratorio (dumps, mutaciones, multicast, `SOL_NETLINK`,
tolerancia a padding final, ACK con pid del emisor y Ethernet sin
`IFLA_INFO_KIND`).

Los smokes de guest ya existen y se ejecutan desde la raíz del workspace con la
ESP preparada:

```bash
python3 repos/kernel-tests/qemu/net-smoke.py esp
python3 repos/kernel-tests/qemu/tcp-smoke.py esp
```

`net-smoke.py` arranca QEMU/OVMF con virtio-net legacy y user-mode networking,
levanta un servidor UDP en `10.0.2.2:45678` y exige `net: ok` y
`net: status=0`. `tcp-smoke.py` hace lo mismo con un servidor TCP de eco en
`10.0.2.2:45679` y exige `tcp: ok` y `tcp: status=0`. La matriz los ejecuta por
defecto (`NET=1`, `TCP=1`) y los omite con el valor `0`.

Validación local vigente: `cargo test` del workspace, clippy para host y UEFI
y `cargo fmt` pasan sin errores. La última ejecución QEMU/OVMF tardó ~28 s de pared (250ms kernel + 24.897s userspace);
NetworkManager muestra `lo` y `eth0` como connected (externally); `ip a`,
`ip route` y las pruebas HTTP/TCP contra `10.0.2.2` funcionan; validación post-instalación superada; `polkit.service` falla en el perfil `core` mínimo (falta `polkitd`), limitación conocida; el único `errno` observado es `enosys` (467), benigno.

## Límites, deuda y próximos pasos

Límites actuales:

- Una sola interfaz; `set_config` permite aplicar la lease DHCP (arranque y
  renovación/rebinding de runtime en `kernel`), pero la pila no modela múltiples
  direcciones simultáneas ni rutas múltiples/FIB mutable. El DNS se publica en
  `NetConfig` y `/etc/resolv.conf` se escribe al arrancar.
- IPv4 sin reensamblado de fragmentos: la pila descarta los fragmentos.
- ICMP responde a echo request y expone sockets ping/raw; los errores type 3/11
  se entregan a TCP/UDP y otros tipos ICMP solo a `SOCK_RAW`. `ping_group_range`
  se expone en `/proc/sys/net/ipv4/ping_group_range` desde `kernel`.
- UDP: sin checksum de salida, sin `connect` en la pila (el peer lo filtra
  `kernel`), cola de 16 datagramas o 64 KiB por socket con descarte del más
  antiguo.
- TCP: activo y pasivo fiable con retransmisión SYN/datos/FIN, RTT/RTO con
  backoff y temporizadores en `poll`, OOO, ventana de recepción dinámica
  (64 KiB/65535), ventana del peer y `window scale` del peer (nuestro campo con
  shift 0), congestión Reno mínima, cola de envío de 128 KiB, `TIME_WAIT`,
  keepalive, fast retransmit e ICMP unreachable. Sin SACK selectivo, SYN
  cookies, PMTU ni más de un MSS por `send`.
- DHCP: solo cliente (DISCOVER/OFFER/REQUEST/ACK/NAK + renew/rebind con
  timers T1/T2/expiry y opciones 58/59), sin relay ni servidor; no abre sockets
  ni toca `NetConfig` (lo hace `kernel`).
- Sin IPv6, NAT, netfilter, DNS aplicado ni TLS; esas piezas son de userland o
  quedan fuera de v1.
- netlink implementa `KOBJECT_UEVENT` (cola acotada, grupos 1 kernel y 2 udev,
  envío usuario-usuario unicast/multicast, payloads crudos y metadatos de
  origen/credenciales en `recv_message`, `set_membership`/`groups_mask` para
  `NETLINK_ADD_MEMBERSHIP`/`DROP_MEMBERSHIP`/`LIST_MEMBERSHIPS`), `ROUTE` de
  laboratorio (inventario/provider de enlaces, direcciones, rutas y vecinos,
  loopback en ifindex 1 y Ethernet en ifindex 2, GETLINK/GETADDR/GETROUTE/
  GETNEIGH con filtros y ACK/DONE, mutaciones NEW/SET de enlace y NEW/DEL de
  dirección/ruta/vecino con multicast a los grupos rtnetlink, tolerancia a
  padding de ceros final y último frame no alineado como Linux, ACK con
  `nlmsg_pid` del emisor cuando el primer header llega a 0, `RouteLink::ethernet` con
  `kind` vacío que no emite `IFLA_INFO_KIND`) y `GENERIC` mínimo (solo
  controlador, sin familias); `SOL_NETLINK` cubre las opciones booleanas y
  `NETLINK_PKTINFO`. El kernel conecta su provider en
  `kernel/src/net/route.rs` (inventario `lo` + interfaz activa, rutas derivadas
  de la configuración de arranque y vecinos ARP, sin FIB mutable) y el hotplug
  multicast al publicar la pila. Las mutaciones de la interfaz activa siguen
  devolviendo `EOPNOTSUPP` con el provider real.
- `AF_UNIX` transporta grupos suplementarios del peer (`set_owner_groups`/`set_peer_identity`/`peer_groups`) para `SO_PEERGROUPS` y derechos `SCM_RIGHTS` como handles opacos en el mensaje
  (el kernel los duplica/instala y libera al descartar o truncar); los streams
  adjuntan derechos al primer byte y guardan credenciales de peer solo si el
  wrapper las conoce. `SOCK_SEQPACKET` conserva límites de mensaje con colas
  acotadas por conexión/dirección (128 mensajes/64 KiB, mensaje máximo 64 KiB)
  y trunca al buffer del receptor sin perder los mensajes siguientes.
- Límites observados en la validación integrada: `ping -c 1` funciona con
  `SOCK_DGRAM` (id/comprobación del kernel) y `SOCK_RAW` con `CAP_NET_RAW`, y
  `ping_group_range` está expuesto en procfs; faltan los errores ICMP completos.
  El DNS externo no es verificable en el entorno de pruebas; LUKS y btrfs quedan
  fuera del MVP; el taint `old-kernel` aparece porque `uname` informa 0.1.0,
  junto a las limitaciones conocidas de polkit/ACL de journal.

Deuda y próximos pasos:

1. Checksum UDP de salida y reensamblado de fragmentos IPv4.
2. netlink: FIB mutable/rutas multipath, TLVs de ACK extendido, hotplug
   dinámico de otros subsistemas, uevent escribible general y fuzzing de los
   payloads.
3. Fuzzing de los parsers ARP/IPv4/TCP/DHCP y del demultiplexado de la pila.
4. Ampliaciones TCP opcionales (SACK selectivo, SYN cookies, PMTU y más de un
   MSS por envío).
5. Fuera de v1: IPv6, NAT/netfilter, DNS/TLS/HTTP en userland y servidor/relay
   DHCP.

Pendientes obligatorios del propietario:

1. Identidad del kernel Kavrion sin romper la ABI Linux: cerrada (2026-12-17).
2. Reducir el tiempo de arranque: cerrado (~28 s de pared).
3. Garantizar la instalación completa de `xinstall`: cerrada con validación
   post-instalación y autoinstalación `cidata`.

Para `xpm`/`xpkg`, la descarga por HTTP/TLS y la verificación de firmas siguen
siendo trabajo de userland sobre esta pila.

## Documentos relacionados y mantenimiento

- [`../README.md`](../README.md): índice del repositorio y enlaces a `docs/`.
- [`tecnica.md`](tecnica.md): índice de las páginas técnicas y regla de lectura.
- Páginas técnicas: [`01`](tecnica/01-arquitectura-formatos.md),
  [`02`](tecnica/02-ethernet-arp-ipv4.md), [`03`](tecnica/03-udp-tcp.md),
  [`04`](tecnica/04-stack-dhcp.md),
  [`05`](tecnica/05-sockets-netdev-netlink.md) y
  [`06`](tecnica/06-tests-limites-seguridad.md).
- [`estructura.md`](estructura.md): árbol, módulos y reglas de dependencia.
- En el workspace, `repos/kernel-tests/qemu/README.md` documenta los smokes
  existentes y sus variables; `repos/kernel/docs/tecnica/06-virtio.md` describe
  el driver virtio-net y `repos/kernel/docs/tecnica/04-ipc-terminal-proc.md` la
  integración con `poll`.

Al cambiar este repo:

1. Si añades un módulo, actualiza el mapa de módulos de este índice y el de
   `estructura.md`.
2. Si añades tests, actualiza el recuento y la columna de verificación; el
   número vigente se obtiene de los `#[test]` de `src/` y `tests/`.
3. Si cambias la API de `NetStack`, actualiza
   [`tecnica/04-stack-dhcp.md`](tecnica/04-stack-dhcp.md) §8 y la tabla de
   interfaz pública de `02-interfaz-publica.md`.
4. No dupliques el diseño de `tecnica/`; enlaza la página y la sección concretas
   y verifica los enlaces a `../src/`.
5. Mantén la regla de capas: protocolos puros arriba, `NetDevice` como seam de
   hardware y nada de syscalls ni wait queues en este crate.

Licencia: doble GPL-3.0-or-later o comercial Kavrion - X - Xscriptor. Copyright (C) 2026 Kavrion - X - Xscriptor.
