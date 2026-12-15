# kernel-net — estructura

## Árbol

```text
kernel-net/
├── Cargo.toml            # crate no_std; deps kernel-abi y kernel-core
├── LICENSE
├── NOTICE
├── README.md             # índice de documentación
├── rust-toolchain.toml   # toolchain del workspace (1.100.0)
├── src/
│   ├── lib.rs            # módulos, docs de crate y reexports
│   ├── addr.rs           # Ipv4Addr, MacAddr
│   ├── checksum.rs       # RFC 1071
│   ├── ethernet.rs       # cabecera Ethernet II
│   ├── arp.rs            # paquete ARP y ArpCache
│   ├── ipv4.rs           # cabecera IPv4 y detección de fragmentos
│   ├── udp.rs            # cabecera UDP
│   ├── tcp.rs            # cabecera TCP y máquina de estados
│   ├── dhcp.rs           # códec BOOTP/DHCP y máquina de estados del cliente
│   ├── stack.rs          # NetStack: ARP, IPv4, ICMP, UDP y demux TCP
│   ├── stack/
│   │   ├── tcp.rs        # estado por conexión, handshake, datos y cierre
│   │   └── tcp/
│   │       ├── segment.rs # constructores, MSS, checksum y secuencias
│   │       └── server.rs  # listeners, SYN_RECV, backlogs y handles
│   ├── socket.rs         # trait Socket y SocketTable
│   ├── netdev.rs         # trait NetDevice y flags
│   ├── loopback.rs       # LoopbackDevice
│   ├── unix.rs           # sockets AF_UNIX: registro, canales, colas y credenciales
│   ├── unix/
│   │   ├── addr_tests.rs # tests de sockaddr_un y pathnames sin NUL
│   │   └── seqpacket.rs  # canal SOCK_SEQPACKET de mensajes acotado y sus tests
│   ├── netlink.rs        # cabeceras, flags, atributos, sockaddr_nl, constantes y reexports
│   └── netlink/
│       ├── socket.rs     # cola, registro, envío/recepción, multicast de grupos y uevent
│       ├── tests.rs      # tests de cabeceras, cola, bind, unicast/multicast y uevent
│       └── route/        # rtnetlink: constants/wire, inventory/provider, request y tests
│           ├── wire.rs   # cabeceras ifinfomsg/ifaddrmsg, atributos y codificación
│           ├── inventory.rs # RouteSnapshot/RouteProvider, loopback por defecto y hotplug
│           ├── request.rs   # validación nlmsghdr y despacho GET/NEW/SET/DEL
│           ├── tests.rs     # tests de constantes, loopback, GETLINK/GETADDR y validación
│           ├── link_tests.rs     # tests de RTM_NEWLINK/SETLINK y NEWADDR/DELADDR
│           ├── provider_tests.rs # tests del provider mutable y de solo lectura
│           └── hotplug_tests.rs  # tests de multicast RTNLGRP_* y membresía
├── tests/
│   ├── support/
│   │   └── mod.rs        # NetDevice fake y helpers de frames
│   ├── stack.rs          # ARP, ICMP, UDP y API de NetStack
│   ├── stack_ipv4.rs     # IPv4, checksum, gateway y broadcast
│   ├── tcp_stack.rs      # handshake, datos, FIN/RST y checksum TCP
│   ├── tcp_server.rs     # listen/accept, SYN_RECV, datos, FIN/RST y backlog
│   └── dhcp.rs           # códec, opciones y estados DISCOVER/OFFER/REQUEST/ACK
└── docs/
    ├── README.md         # índice y estado
    ├── 01-proposito.md ... 06-licencia-y-referencias.md  # páginas del README raíz
    ├── tecnica.md        # índice de la documentación técnica
    ├── tecnica/
    │   ├── 01-arquitectura-formatos.md
    │   ├── 02-ethernet-arp-ipv4.md
    │   ├── 03-udp-tcp.md
    │   ├── 04-stack-dhcp.md
    │   ├── 05-sockets-netdev-netlink.md
    │   └── 06-tests-limites-seguridad.md
    └── estructura.md     # este documento
```

No hay `benches/` ni `examples/`. Los tests unitarios viven en cada módulo con
`#[cfg(test)] mod tests`; los de integración de la pila comparten
`tests/support/mod.rs` como `NetDevice` fake, mientras `tests/dhcp.rs` usa
helpers propios y no necesita red.

## Responsabilidad de cada archivo

| Archivo | Responsabilidad |
|---|---|
| `Cargo.toml` | Paquete, edición 2024, `rust-version = 1.100`; dependencias `kernel-abi` y `kernel-core` |
| `src/lib.rs` | `#![cfg_attr(not(test), no_std)]`, `#![forbid(unsafe_code)]`, `extern crate alloc`, declaración de módulos y reexports. Sin lógica |
| `src/addr.rs` | Direcciones IPv4 y MAC: parseo, formato, clasificación y conversión |
| `src/checksum.rs` | Checksum de Internet y plegado de acarreos |
| `src/ethernet.rs` | Cabecera Ethernet II, EtherTypes, parse/build |
| `src/arp.rs` | Paquete ARP Ethernet/IPv4 y caché acotada con timeout |
| `src/ipv4.rs` | Cabecera IPv4, longitudes, checksum y flag de fragmento |
| `src/udp.rs` | Cabecera UDP de 8 bytes y validación de longitud |
| `src/tcp.rs` | Cabecera TCP, estados/eventos y `TcpConnection` |
| `src/dhcp.rs` | Cabecera BOOTP/DHCP, opciones, builders DISCOVER/REQUEST y máquina de estados del cliente |
| `src/stack.rs` | `NetStack<D>`: configuración, `poll`, resolución ARP, ICMP echo reply, colas UDP, puertos y despacho TCP activo/pasivo |
| `src/stack/tcp.rs` | `TcpConnectionState` por conexión, ISN/MSS, ACK, FIN/RST y despacho |
| `src/stack/tcp/segment.rs` | Constructores de segmento, opción MSS, checksum con pseudo-cabecera y comparación de secuencias |
| `src/stack/tcp/server.rs` | `TcpListener`, `SYN_RECEIVED`, colas de pendientes/aceptadas y handles efímeros |
| `src/socket.rs` | Trait `Socket`, `SocketAddr` y tabla de descriptores |
| `src/netdev.rs` | Trait `NetDevice` y `NetdevFlags` |
| `src/loopback.rs` | Implementación en memoria de `NetDevice` |
| `src/unix.rs` | `AF_UNIX` stream/datagram/seqpacket: registro global `Weak` de pathname/abstract, canales y colas acotadas, `listen`/`accept` para stream y seqpacket, `send_to` con origen, `Ucred`/derechos opacos por mensaje (`*_with_creds_rights`), metadatos de recepción (`recv_with_metadata`) y `peer_creds`. `decode_addr` acepta pathname con NUL o sin él (usa todo `sun_path[..len]`). |
| `src/unix/addr_tests.rs` | Tests host de `decode_addr`: pathname sin NUL, NUL embebido y límite de `sun_path`, más `bind`/`connect` pathname sin NUL en stream y datagram (el rechazo de UTF-8 inválido sigue en `unix::tests`). |
| `src/unix/seqpacket.rs` | Canal `SOCK_SEQPACKET`: colas de mensajes por dirección (128 mensajes/64 KiB), límite de mensaje, truncado, backpressure, `shutdown`/cierre, readiness y tests unitarios del canal y de la API `UnixSocket`. |
| `src/netlink.rs` | Cabeceras, flags, atributos y `sockaddr_nl` netlink; constantes de grupos `KOBJECT_UEVENT`, tipos `RTM_*`, flags y reexports del socket y de `route`. Sin lógica de cola. |
| `src/netlink/socket.rs` | `NetlinkSocket`: cola acotada de datagramas con metadatos de origen/grupo/credenciales, registro global de sockets ligados por `Weak` y `(protocolo, pid)`, autobind, `EADDRINUSE`, envío usuario-usuario unicast/multicast, despacho de peticiones `NETLINK_ROUTE` al kernel, `broadcast_uevent` solo al grupo 1, `broadcast_route_message` por grupo rtnetlink y `recv_message`/`recv`/`peek_len`, `set_membership`/`groups_mask`. |
| `src/netlink/tests.rs` | Tests de host de grupos 1/2/3, bind duplicado, unicast, multicast, colas llenas, cierre, credenciales de origen, `peek_len` y formato de payloads. |
| `src/netlink/route/wire.rs` | Constantes rtnetlink (`RTM_*`, `IFLA_*`, `IFA_*`, `IFF_*`, `IF_OPER_*`, `RT_SCOPE_*`, `RTNLGRP_*`), structs `IfInfoMsg`/`IfAddrMsg`, parseo de atributos y encoders de enlaces, direcciones, ACK, error y DONE. |
| `src/netlink/route/inventory.rs` | `RouteLink`, `RouteAddr`, `RouteIp`, `RouteSnapshot`, trait `RouteProvider`, inventario global con loopback por defecto (`lo`, ifindex 1, MTU 65536, `127.0.0.1/8` y `::1/128`), mutaciones y `broadcast_route_link`/`broadcast_route_addr`. |
| `src/netlink/route/request.rs` | Validación de `nlmsghdr` y alineación por datagrama, despacho de `RTM_GETLINK`, `RTM_GETADDR`, `RTM_GETROUTE`, `RTM_NEWLINK`, `RTM_SETLINK`, `RTM_NEWADDR` y `RTM_DELADDR`, respuestas `NLMSG_ERROR`/`NLMSG_DONE` y ACKs con `seq`/`pid` eco. |
| `src/netlink/route/tests.rs` | Tests de constantes/layout, inventario loopback, GETLINK/GETADDR dump y consulta única, GETROUTE, atributos estándar y validación multi-mensaje. |
| `src/netlink/route/link_tests.rs` | Tests de `RTM_NEWLINK`/`RTM_SETLINK` sobre `lo`, ifindex desconocido, flags no soportados y `RTM_NEWADDR`/`RTM_DELADDR` sobre el inventario por defecto. |
| `src/netlink/route/provider_tests.rs` | Tests de `RouteProvider` de solo lectura (`EOPNOTSUPP`) y mutable (flags, alta/baja de direcciones). |
| `src/netlink/route/hotplug_tests.rs` | Tests de multicast `RTNLGRP_LINK`/`RTNLGRP_IPV4_IFADDR`/`RTNLGRP_IPV6_IFADDR`, metadatos de origen y `set_membership`. |
| `tests/support/mod.rs` | `NetDevice` fake con cola de envío/recepción y constructores de frames |
| `tests/stack.rs` | Integración de ARP, ICMP, UDP y API pública de `NetStack` |
| `tests/stack_ipv4.rs` | Integración de IPv4, checksums, gateway y broadcast |
| `tests/tcp_stack.rs` | Integración del cliente TCP: handshake, datos, MSS, FIN/RST y checksum |
| `tests/tcp_server.rs` | Integración del servidor TCP: listen/accept, SYN_RECV, datos, FIN/RST, backlog y handles |
| `tests/dhcp.rs` | Integración del códec/estado DHCP: opciones, cotas, OFFER/REQUEST/ACK/NAK y transiciones |
| `README.md` | Índice del repositorio y enlaces a `docs/` |
| `docs/README.md` | Índice y estado |
| `docs/tecnica.md` | Índice de la documentación técnica: tabla de páginas y regla de lectura |
| `docs/tecnica/` | Páginas por tema: arquitectura/formatos, Ethernet/ARP/IPv4, UDP/TCP, pila/DHCP, sockets/netdevice/netlink y tests/límites/seguridad |
| `docs/estructura.md` | Este mapa |

## Mapa de módulos

```text
lib
├── addr          -> kernel-core (errores)
├── checksum      -> (sin dependencias internas)
├── ethernet      -> addr
├── arp           -> addr
├── ipv4          -> addr, checksum
├── udp           -> kernel-core (errores)
├── tcp           -> kernel-abi (Errno), kernel-core
├── dhcp          -> addr, kernel-core (errores)
├── stack         -> addr, arp, checksum, ethernet, ipv4, netdev, udp, stack/tcp
├── stack/tcp     -> addr, ipv4, netdev, tcp, stack/tcp/{segment,server}
├── stack/tcp/segment -> addr, checksum, ipv4, tcp
├── stack/tcp/server  -> addr, ipv4, netdev, tcp, stack/tcp/segment, stack
├── socket        -> addr, kernel-abi, kernel-core
├── netdev        -> addr, kernel-core
├── loopback      -> netdev, addr, kernel-core (SpinLock)
├── unix          -> kernel-abi (Errno, Ucred), kernel-core (SpinLock)
├── unix/seqpacket -> unix (UnixRights, err), kernel-abi, kernel-core (SpinLock)
├── netlink       -> kernel-abi (Ucred, Errno), kernel-core (SpinLock)
└── netlink/route -> netlink/socket, kernel-abi, kernel-core, addr
```

Regla: sin ciclos. `addr` y `checksum` son la base; `socket`/`netdev`/`loopback`
no deben importar `stack`/`tcp`/`udp` para evitar acoplar transporte y
descriptor. `stack` es la única pieza que conoce todos los protocolos y el
`NetDevice`.

## Dónde añadir código nuevo

### Un protocolo nuevo (IGMP, ...)

1. Crea `src/<protocolo>.rs` con el parser/builder puro y sus errores.
2. Si solo es formato, no necesita tocar `ipv4.rs`; para despacharlo desde la
   pila, añade la rama en `NetStack::handle_ipv4` y una función `handle_*` en
   `stack.rs` (o un submódulo `stack/<protocolo>.rs` si crece). La pila ya
   existe y despacha ICMP, UDP y TCP; no crees otro `NetStack`.
3. Declara el módulo y reexporta solo los tipos públicos en `lib.rs`.
4. Añade tests de host: caso válido, truncado, longitud inválida, checksum (si
   aplica) y roundtrip; para el despacho, un test de integración en `tests/`.
5. No añadas hardware ni syscalls: el protocolo recibe bytes y devuelve bytes o
   un evento.

### Un socket de transporte nuevo o un cambio en UDP/TCP

1. El formato de cabecera vive en `udp.rs`/`tcp.rs`; el estado de la pila, en
   `stack.rs` (UDP) o `stack/tcp.rs` (TCP).
2. La API pública de la pila se expone como `udp_*`/`tcp_*` y se reexporta en
   `lib.rs` solo si es estable.
3. El bloqueo, las wait queues, `FdObject::Socket` y las syscalls pertenecen a
   `kernel`, no a este crate. Aquí solo se expone la interfaz no bloqueante y
   las consultas de readiness (`udp_readable`, `tcp_readable`, `tcp_writable`).
4. Los tests unitarios cubren el formato y la máquina de estados; los de
   integración, `tests/tcp_stack.rs` y `tests/stack.rs`, usan el `NetDevice`
   fake.

### Un cliente de configuración nuevo (DHCP, ...)

- Mantén el códec y la máquina de estados puros en `src/<protocolo>.rs`:
  reciben bytes, devuelven eventos o bytes, y no abren sockets ni tocan
  `NetConfig`.
- Los temporizadores, la retransmisión y la aplicación de la configuración al
  arranque van en `kernel`; este crate solo expone estados y leases.
- Tests de host en `tests/<protocolo>.rs`: roundtrip, opciones, paquetes
  truncados/corruptos y todas las transiciones válidas e inválidas.

### Un `NetDevice` nuevo

- La implementación real (virtio-net, e1000, ...) se compone en `kernel`, que
  implementa el trait de este crate. `kernel/src/virtio_net.rs` es el ejemplo
  actual; aquí solo se define el contrato y un fake de test.
- Si el trait necesita un método nuevo, añádelo con implementación por defecto
  (`NotSupported`) para no romper implementaciones existentes.
- Un driver de red no debe importar `stack`: la pila recibe el `NetDevice` por
  `Arc`.

### Una familia netlink

`netlink.rs` mantiene las cabeceras, `sockaddr_nl` y las constantes de grupo;
`netlink/socket.rs` concentra el estado del socket, la cola acotada, el registro
global de puertos ligados (con `Drop` y poda de `Weak`) y el despacho
unicast/multicast. `KOBJECT_UEVENT` y `ROUTE` comparten ese motor; `ROUTE`
añade `netlink/route.rs` con submódulos `route/{wire,inventory,request,tests}.rs`.
El inventario por defecto y `set_route_provider`/`clear_route_provider` viven en
`inventory.rs`; el `kernel` instala su provider y llama a
`broadcast_route_link`/`broadcast_route_addr` en hotplug. Si crece uevent,
separa `netlink/uevent.rs` manteniendo `netlink.rs` como módulo raíz que declara
y reexporta.
- Mantén el parseo de cabeceras/atributos en el módulo común y las familias en
  submódulos.
- El único estado global es el registro de sockets ligados; toda alta tiene su
  baja en `Drop` y las entradas muertas se podan en cada operación.

### Un checksum nuevo

- La suma con pseudo-cabecera reutilizable vive en `checksum.rs`; el checksum
  específico de UDP/TCP, en `stack.rs`/`stack/tcp.rs`.

## Dónde van los tests

- **Unitarios**: en cada archivo, `#[cfg(test)] mod tests` (118 tests; 28 en
  `netlink/tests.rs`, 15 en `netlink/route/*_tests.rs`, 20 en `unix.rs`,
  2 en `unix/addr_tests.rs` y 9 en `unix/seqpacket.rs`).
- **Integración de la pila**: en `tests/` (`stack.rs`, `stack_ipv4.rs`,
  `tcp_stack.rs`, `tcp_server.rs`) con `tests/support/mod.rs` como `NetDevice`
  fake, más `tests/dhcp.rs` sin red (57 tests; 175 en total). No requieren red
  real.
- **Fuzzing de parsers**: en la infraestructura de tests del workspace, no como
  código de producción en `src/`.
- Los tests pueden usar `unwrap()`/`expect()`; el código no-test no.

## Qué no debe entrar

- Drivers, MMIO, PCI, DMA, interrupciones o acceso a hardware: `kernel` (driver)
  o `kernel-drivers` (contratos).
- Números de syscall, tablas de errno o estructuras ABI de usuario:
  `kernel-abi`.
- Procesos, scheduler, señales, wait queues o bloqueo: `kernel`.
- Aplicación de DHCP al arranque, sockets/temporizadores DHCP, DNS, TLS,
  herramientas de red o captura de paquetes: `kernel`/userland. El códec y la
  máquina de estados del cliente DHCP sí viven aquí porque son lógica pura.
- Crates externos (`smoltcp`, `pnet`, etc.) o `unsafe`.
- Estado global mutable o tablas de sockets globales sin dueño.
- Copias de cabeceras Linux completas que no se usen.

## Límites y convenciones

- Límite blando de 600 líneas y duro de 800. Al superarlo, divide por
  responsabilidad (`stack/`, `udp/`, `tcp/`, `netlink/`) con `mod.rs` que solo
  declare y reexporte.
- `stack.rs` ronda 530 líneas, `stack/tcp.rs` 591, `dhcp.rs` 574,
  `stack/tcp/server.rs` 340, `netlink/socket.rs` 577, `netlink.rs` 338,
  `netlink/route/wire.rs` 430, `netlink/route/inventory.rs` 389,
  `netlink/route/request.rs` 307, `netlink/route/tests.rs` 531 y
  `netlink/tests.rs` 538; todos quedan por debajo del límite blando. Si crece
  TCP, el siguiente corte natural es `stack/tcp/{state,segment}.rs`.
- `#[repr(C)]` para cabeceras ABI; tests de `size_of`/`offset_of` cuando
  aplique.
- Big-endian en los campos de red; netlink es little-endian.
- Errores tipados; sin `unwrap`/`expect`/`todo!`/`unimplemented!` fuera de
  tests.
- Documentación en español; identificadores y comentarios técnicos en inglés.
