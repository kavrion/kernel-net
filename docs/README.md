# kernel-net — documentación

Esta carpeta documenta `kernel-net`, la pila IPv4 y los módulos de red del
kernel: direcciones, checksum, cabeceras Ethernet/ARP/IPv4/UDP/TCP, caché ARP,
máquina de estados TCP (cliente y servidor pasivo), `NetStack<D>`, tabla de
sockets, trait de netdevice, loopback, cabeceras netlink y el códec/estado del
cliente DHCP. El índice no repite el diseño de `tecnica.md` ni el árbol de
`estructura.md`; sirve para localizar el módulo, la sección y la prueba de cada
cambio.

## Qué es esta carpeta y cómo usarla

`docs/` separa tres responsabilidades:

- `tecnica.md`: arquitectura por capas, formatos, API de la pila, TCP y
  limitaciones.
- `estructura.md`: organización de `src/`, mapa de módulos, dónde añadir
  protocolos, sockets o tests y qué no debe entrar.
- `README.md` (este archivo): portal de navegación y mapa por tareas.

Rutas de lectura recomendadas:

| Perfil | Orden |
|---|---|
| Consumir la API desde `kernel` | `../README.md` → `tecnica.md` §1-§2 → módulo concreto |
| Añadir un protocolo | `estructura.md` §4 «Un protocolo nuevo» → `tecnica.md` §5-§8 |
| Trabajar en UDP o TCP | `tecnica.md` §8 «Pila IPv4» → `../src/stack.rs` y `../src/stack/tcp/` |
| Añadir o cambiar DHCP | `tecnica.md` §8.5 → `../src/dhcp.rs`, `../tests/dhcp.rs` |
| Integrar un driver de red | `estructura.md` §4 «Un `NetDevice` nuevo» → `tecnica.md` §9 |
| Revisar límites | `tecnica.md` §12 → `estructura.md` «Qué no debe entrar» |

Convenciones: documentación en español; identificadores y comentarios técnicos
en inglés; `#![forbid(unsafe_code)]`; sin crates externos ni estado global
mutable.

## Inventario de documentos

| Documento | Propósito | Contenido | Cuándo usarlo | Secciones clave |
|---|---|---|---|---|
| [`../README.md`](../README.md) | Resumen del crate | Propósito, capa, interfaz pública, estado, comandos y próximos pasos | Primera consulta o para ver la API exportada | Interfaz pública, Estado, Cómo probar |
| [`tecnica.md`](tecnica.md) | Diseño técnico | Arquitectura, direcciones, checksum, Ethernet/ARP, IPv4/ICMP, UDP/TCP, pila, sockets/netdevice, netlink, tests y límites | Antes de implementar o revisar un protocolo o la pila | §3 Direcciones, §4 Checksum, §5 Ethernet/ARP, §6 IPv4/ICMP, §7 UDP/TCP, §8 Pila IPv4, §9 Sockets/netdevice, §10 netlink, §11 Tests, §12 Limitaciones |
| [`estructura.md`](estructura.md) | Organización del crate | Árbol, responsabilidad por archivo, mapa de módulos, dónde añadir código, tests y qué no debe entrar | Antes de añadir un módulo o un test | Árbol, Mapa de módulos, Dónde añadir código nuevo, Qué no debe entrar, Límites y convenciones |
| `README.md` | Portal de navegación | Inventario, tareas, módulos, contratos, tests y deuda | Para orientarse rápido | Este documento |

Referencias primarias fuera de `docs/`:
[`../src/lib.rs`](../src/lib.rs) (módulos y re-exports),
[`../Cargo.toml`](../Cargo.toml) (dependencias) y los módulos de `../src/`.

## Mapa orientado a tareas

| Quiero... | Documento y sección | Código | Verificación |
|---|---|---|---|
| Añadir un protocolo (IGMP, ...) | `estructura.md` «Un protocolo nuevo» | `../src/ipv4.rs` (constantes y despacho); módulo nuevo `src/<protocolo>.rs` | Tests del módulo y de la pila; `cargo test -p kernel-net` |
| Cambiar checksum UDP/TCP | `tecnica.md` §4 y §7 | `../src/checksum.rs`, `../src/udp.rs`, `../src/stack.rs`, `../src/stack/tcp.rs` | `checksum::tests`, `udp::tests`, `tests/tcp_stack.rs` |
| Parsear una cabecera IPv4 | `tecnica.md` §6 | `../src/ipv4.rs` (`Ipv4Header::parse`, `verify_header_checksum`) | `ipv4::tests` |
| Detectar o reensamblar fragmentos | `tecnica.md` §6 | `../src/ipv4.rs` (`is_fragment`); la pila descarta fragmentos | `ipv4::tests`, `tests/stack_ipv4.rs` |
| Implementar o cambiar ARP | `tecnica.md` §5 y §8 | `../src/arp.rs`, `../src/stack.rs` (`arp_resolve`, `send_arp_request`) | `arp::tests`, `tests/stack.rs` |
| Entender `NetStack` o `poll` | `tecnica.md` §8 | `../src/stack.rs` (`NetStack`, `NetConfig`, `poll`) | `tests/stack.rs`, `tests/stack_ipv4.rs` |
| Trabajar en TCP (cliente o servidor) | `tecnica.md` §7, §8.3 y §8.4 | `../src/tcp.rs`, `../src/stack/tcp.rs`, `../src/stack/tcp/{segment,server}.rs` | `tcp::tests`, `tests/tcp_stack.rs`, `tests/tcp_server.rs` |
| Añadir o cambiar UDP | `tecnica.md` §7 y §8 | `../src/udp.rs`, `../src/stack.rs` (`udp_*`) | `udp::tests`, `tests/stack.rs` |
| Integrar un `NetDevice` real | `estructura.md` «Un `NetDevice` nuevo» | `../src/netdev.rs` (`NetDevice`); el driver se compone en `kernel` | `netdev::tests`; smokes `net`/`tcp` |
| Añadir una familia netlink | `estructura.md` «Una familia netlink» | `../src/netlink.rs` | `netlink::tests` |
| Añadir flags de interfaz | `tecnica.md` §9 | `../src/netdev.rs` (`NetdevFlags`) | `netdev::tests` |
| Parsear IPv4 o MAC | `tecnica.md` §3 | `../src/addr.rs` (`Ipv4Addr`, `MacAddr`) | `addr::tests` |
| Entender la máquina de estados TCP | `tecnica.md` §7 | `../src/tcp.rs` (`TcpState`, `TcpEvent`, `TcpConnection`) | `tcp::tests` |
| Añadir fuzzing de parsers | `estructura.md` «Dónde van los tests» | Parsers de `../src/arp.rs`, `ipv4.rs`, `tcp.rs` | Infraestructura del workspace; no hay fuzz local todavía |

## Mapa de módulos

| Módulo | Archivo | Responsabilidad | API pública principal | Tests host |
|---|---|---|---|---:|
| `addr` | [`addr.rs`](../src/addr.rs) | Direcciones IPv4 y MAC: parseo estricto, formato y clasificación | `Ipv4Addr`, `MacAddr` | 5 |
| `checksum` | [`checksum.rs`](../src/checksum.rs) | Checksum de Internet RFC 1071 y plegado de acarreos | `internet_checksum`, `verify_checksum`, `carry_fold` | 4 |
| `ethernet` | [`ethernet.rs`](../src/ethernet.rs) | Cabecera Ethernet II de 14 bytes, EtherTypes y build/parse | `EthernetHeader`, `ETHERTYPE_ARP`, `ETHERTYPE_IPV4` | 3 |
| `arp` | [`arp.rs`](../src/arp.rs) | Paquete ARP Ethernet/IPv4 y caché acotada con expiración | `ArpPacket`, `ArpOperation`, `ArpEntry`, `ArpCache` | 6 |
| `ipv4` | [`ipv4.rs`](../src/ipv4.rs) | Cabecera IPv4, longitudes, checksum y detección de fragmentos | `Ipv4Header`, `IPPROTO_ICMP`, `IPPROTO_TCP`, `IPPROTO_UDP` | 6 |
| `udp` | [`udp.rs`](../src/udp.rs) | Cabecera UDP de 8 bytes y validación de longitudes | `UdpHeader` | 3 |
| `tcp` | [`tcp.rs`](../src/tcp.rs) | Cabecera TCP, estados/eventos y contenedor de conexión | `TcpHeader`, `TcpState`, `TcpEvent`, `TcpConnection` | 8 |
| `dhcp` | [`dhcp.rs`](../src/dhcp.rs) | Códec BOOTP/DHCP, opciones y máquina de estados del cliente | `DhcpMessage`, `DhcpOptions`, `DhcpClient`, `DhcpLease`, `DhcpEvent` | 11 |
| `stack` | [`stack.rs`](../src/stack.rs) | Pila IPv4 sobre `NetDevice`: ARP, ICMP echo reply, UDP, TCP activo/pasivo y bucle de `poll` | `NetStack`, `NetConfig`, `TcpAccepted`, `udp_*`, `tcp_*`, constantes de cola, MSS y backlog | 46 (integración) |
| `stack/tcp` | [`stack/tcp.rs`](../src/stack/tcp.rs) | Estado por conexión, demultiplexado, handshake, datos, FIN/RST y cierre | `TcpConnectionState` interno, `tcp_checksum` | incluidos en `stack` |
| `stack/tcp/server` | [`stack/tcp/server.rs`](../src/stack/tcp/server.rs) | Listeners, `SYN_RECEIVED`, colas de pendientes/aceptadas y handles efímeros | `TcpAccepted`, `TCP_DEFAULT_BACKLOG`, `TCP_MAX_BACKLOG` | incluidos en `tcp_server` |
| `stack/tcp/segment` | [`stack/tcp/segment.rs`](../src/stack/tcp/segment.rs) | Constructores de segmento, opción MSS, checksum y comparación de secuencias | `tcp_checksum` | incluidos en `tcp_stack`/`tcp_server` |
| `socket` | [`socket.rs`](../src/socket.rs) | Trait `Socket`, direcciones y tabla de descriptores | `Socket`, `SocketAddr`, `AddressFamily`, `SocketType`, `SocketTable` | 3 |
| `netdev` | [`netdev.rs`](../src/netdev.rs) | Contrato de interfaz de red y flags `IFF_*` | `NetDevice`, `NetdevFlags` | 1 |
| `loopback` | [`loopback.rs`](../src/loopback.rs) | Interfaz `lo` en memoria con cola acotada | `LoopbackDevice` | 5 |
| `netlink` | [`netlink.rs`](../src/netlink.rs) | Cabeceras netlink, flags, atributos y alineación | `NlMsgHeader`, `NlMsgFlags`, `NetlinkMessage`, `NlAttrHeader` | 5 |

Total actual: **106 tests de host** (49 unitarios y 57 de integración en
`tests/`).

## Contratos con el kernel y reglas de dependencia

Dependencias del crate:

```text
kernel-net -> kernel-abi   (Errno)
           -> kernel-core  (KernelError, KernelResult, SpinLock)
```

Contratos que no deben romperse:

- `NetStack<D>` es genérica sobre `NetDevice` y no conoce procesos ni
  syscalls. `poll` drena el dispositivo sin bloquear y devuelve si procesó
  alguna trama; el llamador decide cuándo repetir y cómo despertar waiters.
- `NetConfig` es estática (`ip`, `prefix_len`, `gateway`, `dns`). La pila no
  negocia configuración ni tiene rutas múltiples; el cliente DHCP solo produce
  el estado/lease, que `kernel` aplicará al arrancar.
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
- No hay estado global mutable en este crate: `NetStack` y las tablas las posee
  el llamador. `kernel` sí publica una pila global protegida por `SpinLock`.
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
- `kernel/src/virtio_net.rs` implementa `NetDevice` sobre virtio-net legacy y
  `kernel/src/net.rs` construye `NetStack<VirtioNet>` con la configuración de
  QEMU user-mode.
- La pila expone `listen`/`accept` no bloqueantes, pero no tiene
  retransmisión, RTT, temporizadores ni ventana dinámica. `kernel` mantiene
  todavía las syscalls 41-53 sin `listen`/`accept`; cablearlas, el bloqueo y
  las wait queues son trabajo de `kernel`, no de este crate. La aplicación de
  DHCP al arranque y sus temporizadores tampoco están aquí.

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
TCP con un `NetDevice` fake (`tests/support`), y códec/estado DHCP sin red.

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

## Límites, deuda y próximos pasos

Límites actuales:

- Una sola interfaz y configuración estática; sin rutas ni configuración
  dinámica aplicada. El módulo `dhcp` calcula el lease, pero no toca
  `NetConfig`; `NetConfig::dns` sigue siendo informativo.
- IPv4 sin reensamblado de fragmentos: la pila descarta los fragmentos.
- ICMP solo responde a echo request; no hay errores ICMP ni otros tipos.
- UDP: sin checksum de salida, sin `connect` en la pila (el peer lo filtra
  `kernel`), cola de 16 datagramas o 64 KiB por socket con descarte del más
  antiguo.
- TCP: apertura activa y pasiva (`listen`/`accept`) con colas acotadas. Sin
  retransmisión, RTO, temporizadores, ventana dinámica ni reensamblado fuera de
  orden; un `send` acepta como mucho un MSS y la ventana anunciada es fija
  (65535). No hay `TIME_WAIT` temporizado: el handle permanece hasta
  `tcp_unbind`.
- DHCP: solo cliente (DISCOVER/OFFER/REQUEST/ACK/NAK), sin renovación,
  rebinding, relay/agente ni servidor; sin temporizadores ni sockets.
- Sin IPv6, NAT, netfilter, DNS aplicado ni TLS; esas piezas son de userland o
  quedan fuera de v1.
- netlink solo define cabeceras, flags y alineación; no hay familias
  registradas.

Deuda y próximos pasos coherentes con F3.3:

1. TCP completo: retransmisión con RTO/backoff, temporizadores, ventana
   dinámica y reensamblado de segmentos fuera de orden.
2. Cablear `listen`/`accept` en `kernel`: syscalls, `FdObject::Socket`, wait
   queues y traducción de handles a descriptores.
3. Checksum UDP de salida y reensamblado de fragmentos IPv4.
4. Aplicación de DHCP/DNS al arranque, temporizadores de descubrimiento y
   renovación, e interfaz múltiple con rutas.
5. netlink: `KOBJECT_UEVENT` y `ROUTE` con atributos.
6. Fuzzing de los parsers ARP/IPv4/TCP/DHCP y del demultiplexado de la pila.

Para `xpm`/`xpkg`, la descarga por HTTP/TLS y la verificación de firmas siguen
siendo trabajo de userland sobre esta pila.

## Documentos relacionados y mantenimiento

- [`../README.md`](../README.md): resumen, API y comandos.
- [`tecnica.md`](tecnica.md): diseño, formatos y limitaciones.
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
3. Si cambias la API de `NetStack`, actualiza `tecnica.md` §8 y la tabla de
   interfaz pública de `../README.md`.
4. No dupliques el diseño de `tecnica.md`; enlaza la sección concreta y verifica
   los enlaces a `../src/`.
5. Mantén la regla de capas: protocolos puros arriba, `NetDevice` como seam de
   hardware y nada de syscalls ni wait queues en este crate.

Licencia: doble GPL-3.0-or-later o comercial Kavrion - X - Xscriptor. Copyright (C) 2026 Kavrion - X - Xscriptor.
