# kernel-net — documentación

Esta carpeta documenta `kernel-net`, el conjunto de módulos de red del kernel
que no dependen de hardware: direcciones, checksum, cabeceras Ethernet/ARP/
IPv4/UDP/TCP, caché ARP, máquina de estados TCP, tabla de sockets, trait de
netdevice, loopback y cabeceras netlink. El índice no repite el diseño de
`tecnica.md` ni el árbol de `estructura.md`; sirve para localizar el módulo, la
sección y la prueba de cada cambio.

## Qué es esta carpeta y cómo usarla

`docs/` separa tres responsabilidades:

- `tecnica.md`: arquitectura por capas, formatos, errores y limitaciones.
- `estructura.md`: organización de `src/`, mapa de módulos, dónde añadir
  protocolos o sockets y qué no debe entrar.
- `README.md` (este archivo): portal de navegación y mapa por tareas.

Rutas de lectura recomendadas:

| Perfil | Orden |
|---|---|
| Consumir la API desde `kernel` | `../README.md` → `tecnica.md` §1-§2 → módulo concreto |
| Añadir un protocolo | `estructura.md` §4 «Un protocolo nuevo» → `tecnica.md` §5-§7 |
| Añadir un socket | `estructura.md` §4 «Un socket de transporte» → `tecnica.md` §8 |
| Integrar un driver de red | `estructura.md` §4 «Un `NetDevice` nuevo» → `tecnica.md` §8 |
| Revisar límites | `tecnica.md` §11-§12 → `estructura.md` «Qué no debe entrar» |

Convenciones: documentación en español; identificadores y comentarios técnicos
en inglés; `#![forbid(unsafe_code)]`; sin crates externos ni estado global
mutable.

## Inventario de documentos

| Documento | Propósito | Contenido | Cuándo usarlo | Secciones clave |
|---|---|---|---|---|
| [`../README.md`](../README.md) | Resumen del crate | Propósito, capa, interfaz pública, estado, comandos y próximos pasos | Primera consulta o para ver la API exportada | Interfaz pública, Estado, Cómo probar |
| [`tecnica.md`](tecnica.md) | Diseño técnico | Arquitectura, direcciones, checksum, Ethernet/ARP, IPv4, UDP/TCP, sockets, netdevice/loopback, netlink, tests y límites | Antes de implementar o revisar un protocolo | §3 Direcciones, §4 Checksum, §5 Ethernet/ARP, §6 IPv4, §7 UDP/TCP, §8 Sockets/netdevice, §9 netlink, §10 Tests, §11 Limitaciones, §12 Dependencias |
| [`estructura.md`](estructura.md) | Organización del crate | Árbol, responsabilidad por archivo, mapa de módulos, dónde añadir código, tests y qué no debe entrar | Antes de añadir un módulo o un test | Árbol, Mapa de módulos, Dónde añadir código nuevo, Qué no debe entrar, Límites y convenciones |
| `README.md` | Portal de navegación | Inventario, tareas, módulos, contratos, tests y deuda | Para orientarse rápido | Este documento |

Referencias primarias fuera de `docs/`:
[`../src/lib.rs`](../src/lib.rs) (módulos y re-exports),
[`../Cargo.toml`](../Cargo.toml) (dependencias) y los módulos de `../src/`.

## Mapa orientado a tareas

| Quiero... | Documento y sección | Código | Verificación |
|---|---|---|---|
| Añadir un protocolo (ICMP, IGMP, ...) | `estructura.md` «Un protocolo nuevo» | `../src/ipv4.rs` (constantes y despacho futuro); módulo nuevo `src/<protocolo>.rs` | Tests del módulo; `cargo test -p kernel-net --offline` |
| Implementar checksum UDP/TCP con pseudo-cabecera | `tecnica.md` §4 y §7 | `../src/checksum.rs` (`carry_fold`), `../src/udp.rs`, `../src/tcp.rs` | `checksum::tests`, `udp::tests`, `tcp::tests` |
| Parsear una cabecera IPv4 | `tecnica.md` §6 | `../src/ipv4.rs` (`Ipv4Header::parse`, `verify_header_checksum`) | `ipv4::tests` |
| Detectar o reensamblar fragmentos | `tecnica.md` §6 | `../src/ipv4.rs` (`is_fragment`); no hay reensamblado | `ipv4::tests` |
| Implementar un socket UDP o TCP | `estructura.md` «Un socket de transporte» | `../src/socket.rs` (`Socket`, `SocketTable`) | `socket::tests`; sin integración con la pila todavía |
| Conectar loopback con IPv4/ICMP | `tecnica.md` §8 | `../src/loopback.rs`, `../src/netdev.rs` | `loopback::tests`; pendiente de pipeline |
| Añadir un `NetDevice` real | `estructura.md` «Un `NetDevice` nuevo» | `../src/netdev.rs` (`NetDevice`); el transporte va en `kernel-drivers` y el driver se compone en `kernel` | `netdev::tests`; sin virtio-net actual |
| Integrar virtio-net | `tecnica.md` §8 y §11 | No existe hoy: el trait está en `../src/netdev.rs`; `kernel-drivers` aporta el transporte y `kernel` compone el `NetDevice` | Sin test ni smoke de red actual |
| Añadir una familia netlink | `estructura.md` «Una familia netlink» | `../src/netlink.rs` | `netlink::tests` |
| Añadir flags de interfaz | `tecnica.md` §8 | `../src/netdev.rs` (`NetdevFlags`) | `netdev::tests` |
| Parsear IPv4 o MAC | `tecnica.md` §3 | `../src/addr.rs` (`Ipv4Addr`, `MacAddr`) | `addr::tests` |
| Entender la máquina de estados TCP | `tecnica.md` §7 | `../src/tcp.rs` (`TcpState`, `TcpEvent`, `TcpConnection`) | `tcp::tests` |
| Ajustar la caché ARP | `tecnica.md` §5 | `../src/arp.rs` (`ArpCache`) | `arp::tests` |
| Añadir fuzzing de parsers | `estructura.md` «Dónde van los tests» | Parsers de `../src/arp.rs`, `ipv4.rs`, `tcp.rs` | Infraestructura del workspace; no hay fuzz local todavía |
| Revisar límites de dependencia | `tecnica.md` §12; `estructura.md` «Qué no debe entrar» | `../Cargo.toml`, `../src/lib.rs` | `cargo check -p kernel-net --offline` |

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
| `socket` | [`socket.rs`](../src/socket.rs) | Trait `Socket`, direcciones y tabla de descriptores | `Socket`, `SocketAddr`, `AddressFamily`, `SocketType`, `SocketTable` | 3 |
| `netdev` | [`netdev.rs`](../src/netdev.rs) | Contrato de interfaz de red y flags `IFF_*` | `NetDevice`, `NetdevFlags` | 1 |
| `loopback` | [`loopback.rs`](../src/loopback.rs) | Interfaz `lo` en memoria con cola acotada | `LoopbackDevice` | 5 |
| `netlink` | [`netlink.rs`](../src/netlink.rs) | Cabeceras netlink, flags, atributos y alineación | `NlMsgHeader`, `NlMsgFlags`, `NetlinkMessage`, `NlAttrHeader` | 5 |

Total actual: **49 tests de host**.

## Contratos con el kernel y reglas de dependencia

Dependencias del crate:

```text
kernel-net -> kernel-abi   (Errno)
           -> kernel-core  (KernelError, KernelResult, SpinLock)
```

Contratos que no deben romperse:

- `Socket` es object-safe y usa `&self`; cada implementación sincroniza sus
  colas. `SocketTable` reparte descriptores desde `FIRST_DYNAMIC_FD = 3`,
  capacidad por defecto 1024 y errores `EMFILE`/`EBADF`.
- `NetDevice` expone nombre, MAC, MTU, flags, `send` y `recv`; los métodos de
  envío/recepción devuelven `NotSupported` por defecto para no romper
  implementaciones existentes.
- Los parsers trabajan sobre buffers del llamador, validan longitudes antes de
  cortar y devuelven `InvalidArgument`, `Corrupted` o `NotSupported` según el
  caso.
- Los campos de red van en big-endian; netlink es little-endian.
- No hay estado global mutable: las tablas y cachés las posee el llamador.
- Los ticks de `ArpCache` son abstractos; por convención, segundos. La caché no
  genera tráfico ARP.

Integración con `kernel`:

- `kernel` reexporta el crate como `kernel::net`.
- El bloqueo, las wait queues, las syscalls y la traducción de `poll` pertenecen
  a `kernel`; aquí solo se expone la interfaz no bloqueante y
  `poll_readable`/`poll_writable`.
- No hay pipeline RX/TX ni registro de protocolos: los módulos son independientes
  y testeables, no una pila conectada.
- virtio-net no existe todavía. El transporte virtio puede vivir en
  `kernel-drivers`; la implementación de `NetDevice` se compone en `kernel`, que
  depende de ambos crates y respeta las reglas de dependencia.

Reglas de dependencia:

- Prohibido depender de `kernel`, `kernel-drivers`, `kernel-fs`, `kernel-gfx`,
  `kernel-user` o `kernel-tools`.
- Sin drivers, MMIO, PCI, DMA, interrupciones ni acceso a hardware.
- Sin números de syscall, tablas errno ni structs ABI de usuario; eso vive en
  `kernel-abi`.
- Sin procesos, scheduler, señales, wait queues ni bloqueo; eso vive en
  `kernel`.
- `addr` y `checksum` son la base; `socket`/`netdev`/`loopback` no deben
  importar `tcp`/`udp` para evitar acoplar transporte y descriptor.

## Tests host y smokes QEMU

Comandos locales:

```bash
cargo test -p kernel-net
cargo check -p kernel-net
```

Cobertura de host: parseo y formato de direcciones, checksum RFC 1071,
Ethernet/ARP, IPv4 y fragmentos, UDP, estados TCP, tabla de sockets, flags de
netdevice, loopback y cabeceras netlink.

No hay smoke QEMU de red porque todavía no existe un driver de red ni un
pipeline que conecte un `NetDevice` con Ethernet/IPv4. `virtio-smoke.py` prueba
virtio-blk y virtio-rng, no virtio-net. Cuando exista la integración, el smoke
debe ir en `repos/kernel-tests/qemu/` y ejecutarse desde la raíz del workspace,
por ejemplo:

```bash
python3 repos/kernel-tests/qemu/net-smoke.py esp
```

Ese script no existe hoy; no debe documentarse como disponible. Tampoco hay
carpeta `tests/` local: los 49 tests son unitarios y viven en cada módulo.

## Límites, deuda y próximos pasos

Límites actuales:

- Sin pipeline de recepción/transmisión ni registro de protocolos.
- Sin ICMP; `IPPROTO_ICMP` es solo una constante.
- Sin checksum UDP/TCP con pseudo-cabecera ni reensamblado de fragmentos IPv4.
- Sin sockets UDP/TCP conectados a la pila, wait queues ni integración con
  syscalls.
- Sin retransmisión, RTO, ventanas ni temporizadores TCP; la máquina de estados
  solo modela apertura/cierre.
- Loopback no inyecta en IPv4/ICMP; ARP no genera tráfico.
- Sin virtio-net ni ningún driver de red.
- Sin IPv6, NAT, netfilter, DHCP, DNS ni TLS; esas piezas son de userland o
  quedan fuera de v1.
- netlink solo define cabeceras, flags y alineación; no hay familias
  registradas.

Deuda y próximos pasos coherentes con F3:

1. Conectar loopback con IPv4/ICMP para un ping local.
2. Implementar checksums UDP/TCP con pseudo-cabecera.
3. Sockets UDP/TCP sobre `SocketTable` y wait queues, con la integración de
   bloqueo en `kernel`.
4. Retransmisión TCP con RTO/backoff y ventana simple.
5. ARP request/reply sobre un `NetDevice` real, con virtio-net como primer
   driver.
6. netlink: `KOBJECT_UEVENT` y `ROUTE` con atributos.
7. Fuzzing de los parsers ARP/IPv4/TCP.

`virtio-net` y la red de F3 son trabajo pendiente; no deben presentarse como
implementados. Para `xpm`/`xpkg`, la descarga y verificación requieren primero
esta pila y el driver de red.

## Documentos relacionados y mantenimiento

- [`../README.md`](../README.md): resumen, API y comandos.
- [`tecnica.md`](tecnica.md): diseño, formatos y limitaciones.
- [`estructura.md`](estructura.md): árbol, módulos y reglas de dependencia.
- En el workspace, `repos/kernel-tests/qemu/README.md` documenta los smokes
  existentes y sus variables.

Al cambiar este repo:

1. Si añades un módulo, actualiza el mapa de módulos de este índice y el de
   `estructura.md`.
2. Si añades tests, actualiza el recuento y la columna de verificación; el
   número vigente se obtiene de los `#[test]` de `src/`.
3. Si añades un smoke, enlaza el script y sus variables en la tabla de tests;
   no anuncies scripts que aún no existen.
4. No dupliques el diseño de `tecnica.md`; enlaza la sección concreta y verifica
   los enlaces a `../src/`.
5. Mantén la regla de capas: protocolos puros arriba, `NetDevice` como seam de
   hardware y nada de syscalls ni wait queues en este crate.

Licencia: GPL-3.0-or-later. Copyright (C) 2026 xscriptor.
