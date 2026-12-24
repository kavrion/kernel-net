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
│   ├── icmp.rs           # cabecera ICMP echo, checksum y helpers de ping socket
│   ├── udp.rs            # cabecera UDP
│   ├── tcp.rs            # cabecera TCP y máquina de estados
│   ├── dhcp.rs           # códec BOOTP/DHCP y máquina de estados del cliente
│   ├── stack.rs          # NetStack: ARP, IPv4, ICMP, loopback, UDP y demux TCP
│   ├── stack/
│   │   ├── icmp.rs       # tabla de sockets ICMP ping/raw, entrega y colas acotadas
│   │   ├── tcp.rs        # estado por conexión, demux, handshake, cierre y errores
│   │   └── tcp/
│   │       ├── segment.rs # constructores, MSS/window scale, checksum y secuencias
│   │       ├── server.rs  # listeners, SYN_RECV, SYN|ACK, backlogs y handles
│   │       ├── icmp_error.rs # ICMP unreachable/time exceeded a TCP/UDP
│   │       └── state/     # mod.rs (conexión), receive.rs (OOO), send.rs (RTO/cwnd/keepalive)
│   ├── socket.rs         # trait Socket y SocketTable
│   ├── netdev.rs         # trait NetDevice y flags
│   ├── loopback.rs       # LoopbackDevice
│   ├── unix.rs           # sockets AF_UNIX: registro, canales, colas y credenciales
│   ├── unix/
│   │   ├── addr_tests.rs # tests de sockaddr_un y pathnames sin NUL
│   │   ├── groups_tests.rs # tests de grupos suplementarios del peer
│   │   └── seqpacket.rs  # canal SOCK_SEQPACKET de mensajes acotado y sus tests
│   ├── netlink.rs        # cabeceras, flags, atributos, sockaddr_nl, constantes y reexports
│   └── netlink/
│       ├── route.rs      # raíz de rtnetlink: declara submódulos y reexporta
│       ├── socket.rs     # registro, bind, envío/recepción, multicast, opciones y uevent
│       ├── queue.rs      # cola acotada de datagramas con peek y metadatos
│       ├── options.rs    # opciones booleanas SOL_NETLINK compartidas
│       ├── generic.rs    # controlador NETLINK_GENERIC mínimo
│       ├── tests.rs      # tests de cabeceras, cola, bind, unicast/multicast y uevent
│       ├── socket_tests.rs  # tests de opciones y peek sin consumir
│       ├── generic_tests.rs # tests del controlador genérico
│       └── route/        # rtnetlink: wire, modelos, provider, peticiones y tests
│           ├── wire.rs       # ifinfomsg/ifaddrmsg, atributos y codificación
│           ├── route_wire.rs # rtmsg/ndmsg, RTA/NDA/RTPROT/RTN/NUD y codificación
│           ├── entries.rs    # RouteEntry y RouteNeighbor
│           ├── inventory.rs  # modelos, RouteProvider, snapshot y broadcasts
│           ├── apply.rs      # estado global, provider y mutaciones con broadcast
│           ├── request.rs    # validación nlmsghdr, padding final, GETLINK/GETADDR y ACK/DONE
│           ├── route_request.rs # GET/NEW/DEL de rutas y vecinos
│           ├── tests.rs      # tests de constantes, loopback y validación
│           ├── link_tests.rs     # tests de RTM_NEWLINK/SETLINK y NEWADDR/DELADDR
│           ├── provider_tests.rs # tests del provider, solo lectura y padding final
│           ├── hotplug_tests.rs  # tests de multicast RTNLGRP_* y membresía
│           └── route_tests.rs    # tests de rutas, vecinos y multicast de mutación
├── tests/
│   ├── support/
│   │   └── mod.rs        # NetDevice fake y helpers de frames
│   ├── stack.rs          # ARP, ICMP, UDP y API de NetStack
│   ├── stack_icmp.rs     # sockets ICMP ping/raw, loopback y filtrado
│   ├── stack_ipv4.rs     # IPv4, checksum, gateway y broadcast
│   ├── tcp_stack.rs      # handshake, datos, FIN/RST y checksum TCP
│   ├── tcp_stream.rs     # flujo > 64 KiB, ventana dinámica y ACK de actualización
│   ├── tcp_server.rs     # listen/accept, SYN_RECV, datos, FIN/RST y backlog
│   ├── tcp_reliable.rs   # retransmisión, OOO, ventanas, cierre, RST, keepalive, ICMP
│   └── dhcp.rs           # códec, opciones, estados y renovación/rebinding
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
| `src/icmp.rs` | Cabecera ICMP echo (`IcmpHeader`), `build_echo`, `refresh_checksum` y `prepare_ping_message` |
| `src/udp.rs` | Cabecera UDP de 8 bytes y validación de longitud |
| `src/tcp.rs` | Cabecera TCP, estados/eventos y `TcpConnection` |
| `src/dhcp.rs` | Cabecera BOOTP/DHCP, opciones (incl. 58/59), builders DISCOVER/REQUEST/RENEW/REBIND, estados Bound/Renewing/Rebinding y timers |
| `src/stack.rs` | `NetStack<D>`: configuración mutable, reloj real/`poll_at`, ARP con reintentos, entrega local, despacho ICMP/UDP/TCP, temporizadores, contadores y snapshot |
| `src/stack/icmp.rs` | `IcmpKind`, tabla `IcmpSockets`, bind de id/IP, envío ping/raw, recepción con cabecera IP o sin ella, colas de 16 mensajes/64 KiB y `handle_icmp` |
| `src/stack/tcp.rs` | API TCP de `NetStack` (`tcp_alloc`/`bind`/`connect`/`send`/`recv`/`peek`/`close`, opciones/errores), demux, handshake, `TIME_WAIT`, transmisión/reintentos, flush de ventana y despacho |
| `src/stack/tcp/state/mod.rs` | `TcpConnectionState`: campos, `prepare_active/passive`, ingestión con OOO, FIN, error/timeout, `TIME_WAIT` |
| `src/stack/tcp/state/receive.rs` | Cola RX acotada con reserva OOO, ventana anunciada y drenaje |
| `src/stack/tcp/state/send.rs` | Cola de envío/retransmisión, RTT/RTO, congestión, ventana del peer, keepalive |
| `src/stack/tcp/segment.rs` | Constructores de segmento, opciones MSS/window scale, checksum con pseudo-cabecera y comparación de secuencias |
| `src/stack/tcp/icmp_error.rs` | Errores ICMP type 3/11 entregados a conexiones TCP y sockets UDP |
| `src/stack/tcp/server.rs` | `TcpListener`, `SYN_RECEIVED`, opciones de `SYN|ACK`, retransmisión, colas de pendientes/aceptadas y handles efímeros |
| `src/socket.rs` | Trait `Socket`, `SocketAddr` y tabla de descriptores |
| `src/netdev.rs` | Trait `NetDevice` y `NetdevFlags` |
| `src/loopback.rs` | Implementación en memoria de `NetDevice` |
| `src/unix.rs` | `AF_UNIX` stream/datagram/seqpacket: registro global `Weak` de pathname/abstract, canales y colas acotadas, `listen`/`accept` para stream y seqpacket, `send_to` con origen, `Ucred`/derechos opacos por mensaje (`*_with_creds_rights`), metadatos de recepción (`recv_with_metadata`), `peer_creds` y grupos suplementarios del peer (`set_owner_groups`, `set_peer_identity`, `peer_groups`, `connect_with_creds_and_groups`, `remove_registered_path` y `rename_registered_path`). `decode_addr` acepta pathname con NUL o sin él (usa todo `sun_path[..len]`). |
| `src/unix/addr_tests.rs` | Tests host de `decode_addr`: pathname sin NUL, NUL embebido y límite de `sun_path`, más `bind`/`connect` pathname sin NUL en stream y datagram (el rechazo de UTF-8 inválido sigue en `unix::tests`). |
| `src/unix/groups_tests.rs` | Tests host de grupos suplementarios propagados por `socketpair`/stream/seqpacket y peer desconocido/datagram. |
| `src/unix/seqpacket.rs` | Canal `SOCK_SEQPACKET`: colas de mensajes por dirección (128 mensajes/64 KiB), límite de mensaje, truncado, backpressure, `shutdown`/cierre, readiness y tests unitarios del canal y de la API `UnixSocket`. |
| `src/netlink.rs` | Cabeceras, flags, atributos y `sockaddr_nl` netlink; constantes de protocolos (`ROUTE`, `KOBJECT_UEVENT`, `GENERIC`), grupos `KOBJECT_UEVENT`, opciones `SOL_NETLINK`, tipos `RTM_*`, flags de generic netlink y reexports del socket, cola, opciones y `route`. Sin lógica de cola. |
| `src/netlink/socket.rs` | `NetlinkSocket`: registro global de sockets ligados por `Weak` y `(protocolo, pid)`, autobind, `EADDRINUSE`, envío usuario-usuario unicast/multicast, despacho de peticiones `NETLINK_ROUTE`/`NETLINK_GENERIC` (sustituye `nlmsg_pid = 0` por el pid del emisor), `broadcast_uevent` solo al grupo 1, `broadcast_route_message` por grupo rtnetlink, `recv_message`/`peek_message`/`recv`/`peek_len`, `set_membership`/`groups_mask` y opciones `SOL_NETLINK`. |
| `src/netlink/queue.rs` | Cola acotada (`MAX_QUEUED_MESSAGES`/`MAX_QUEUED_BYTES`) de `Datagram` con metadatos de origen/grupo/credenciales, `push`/`pop`/`peek` y contador de overflow. |
| `src/netlink/options.rs` | `NetlinkOptions`: almacenamiento y validación de `PKTINFO`, `BROADCAST_ERROR`, `NO_ENOBUFS`, `LISTEN_ALL_NSID`, `CAP_ACK`, `EXT_ACK` y `GET_STRICT_CHK`. |
| `src/netlink/generic.rs` | `NETLINK_GENERIC` mínimo: solo controlador, dump con `NLMSG_DONE` vacío, `ENOENT` en `GETFAMILY` y `EOPNOTSUPP` para el resto; no expone familias. |
| `src/netlink/tests.rs` | Tests de host de grupos 1/2/3, bind duplicado, unicast, multicast, colas llenas, cierre, credenciales de origen, `peek_len` y formato de payloads. |
| `src/netlink/socket_tests.rs` | Tests de opciones booleanas `SOL_NETLINK` y `peek_message` sin consumir. |
| `src/netlink/generic_tests.rs` | Tests del socket genérico, dump del controlador y errores honestos. |
| `src/netlink/route/wire.rs` | Constantes `IFLA_*`/`IFA_*`/`IFF_*`/`IF_OPER_*`/`RT_SCOPE_*`/`RTNLGRP_*`, structs `IfInfoMsg`/`IfAddrMsg`, parseo de atributos y encoders de enlaces, direcciones, ACK, error y DONE. `IFLA_LINKINFO`/`IFLA_INFO_KIND` solo se emiten si `RouteLink::kind` no está vacío. |
| `src/netlink/route/route_wire.rs` | `RtMsg`/`NdMsg`, constantes `RTA_*`/`NDA_*`/`NUD_*`/`RTN_*`/`RTPROT_*`/`RT_TABLE_*`/`RTM_F_*` y encoders de rutas y vecinos. |
| `src/netlink/route/entries.rs` | `RouteEntry` (familia, destino, prefijo, tabla, protocolo, gateway, interfaz, prioridad) y `RouteNeighbor` (familia, interfaz, estado, destino, MAC). |
| `src/netlink/route/inventory.rs` | `RouteLink`, `RouteAddr`, `RouteIp`, `RouteSnapshot`, trait `RouteProvider`, loopback por defecto (`lo`, ifindex 1, `ARPHRD_LOOPBACK`, `127.0.0.1/8`, `::1/128`, rutas de loopback), `RouteLink::ethernet` (`ARPHRD_ETHER`, `kind` vacío) y funciones `broadcast_route_*`; el provider real usa ifindex 2 para Ethernet. |
| `src/netlink/route/apply.rs` | Estado global con provider opcional, overlay de loopback y aplicación de mutaciones de enlace/dirección/ruta/vecino con broadcast. |
| `src/netlink/route/request.rs` | Validación de `nlmsghdr` y alineación por datagrama: tolera padding de ceros tras el último mensaje y un último frame no alineado como Linux, pero rechaza un primer mensaje malformado; despacho de `GETLINK`/`GETADDR`/`NEWLINK`/`SETLINK`/`NEWADDR`/`DELADDR` y ACK/DONE; delega rutas y vecinos. |
| `src/netlink/route/route_request.rs` | `GETROUTE`/`NEWROUTE`/`DELROUTE` y `GETNEIGH`/`NEWNEIGH`/`DELNEIGH`, validación de atributos, filtros de dump y errores (`ENODEV`/`EINVAL`/`EEXIST`/`ESRCH`/`ENOENT`/`EOPNOTSUPP`). |
| `src/netlink/route/tests.rs` | Tests de constantes/layout, inventario loopback con rutas, GETLINK/GETADDR dump y consulta única, GETROUTE, atributos estándar y validación multi-mensaje. |
| `src/netlink/route/link_tests.rs` | Tests de `RTM_NEWLINK`/`RTM_SETLINK` sobre `lo`, ifindex desconocido, flags no soportados y `RTM_NEWADDR`/`RTM_DELADDR` sobre el inventario por defecto. |
| `src/netlink/route/provider_tests.rs` | Tests de `RouteProvider` de solo lectura (`EOPNOTSUPP`), mutable (flags, alta/baja de direcciones), Ethernet sin `IFLA_LINKINFO`/`IFLA_INFO_KIND` y regresión de padding de ceros al final del datagrama. |
| `src/netlink/route/hotplug_tests.rs` | Tests de multicast `RTNLGRP_LINK`/`RTNLGRP_IPV4_IFADDR`/`RTNLGRP_IPV6_IFADDR`, metadatos de origen y `set_membership`. |
| `src/netlink/route/route_tests.rs` | Tests de dumps/filtros/lookup de rutas, mutaciones NEW/DEL de rutas y vecinos, errores y multicast `RTNLGRP_IPV4_ROUTE`/`RTNLGRP_IPV6_ROUTE`/`RTNLGRP_NEIGH`/`RTNLGRP_LINK`/`RTNLGRP_*_IFADDR`. |
| `tests/support/mod.rs` | `NetDevice` fake con cola de envío/recepción y constructores de frames |
| `tests/stack.rs` | Integración de ARP, ICMP, UDP y API pública de `NetStack` |
| `tests/stack_ipv4.rs` | Integración de IPv4, checksums, gateway y broadcast |
| `tests/tcp_stack.rs` | Integración del cliente TCP: handshake, datos, MSS, FIN/RST y checksum |
| `tests/tcp_stream.rs` | Integración de recepción >64 KiB: llena la cola, comprueba ventana 0, bytes fuera de ventana sin ACK, actualización de ventana al drenar, `tcp_peek` sin consumir y datos en `FinWait1` |
| `tests/tcp_server.rs` | Integración del servidor TCP: listen/accept, SYN_RECV, datos, FIN/RST, backlog y handles |
| `tests/tcp_reliable.rs` | Retransmisión SYN/datos/FIN, RTO/backoff/timeout, ventana del peer/cero, OOO, `TIME_WAIT`, `RST`, keepalive, ICMP unreachable, window scale y fast retransmit |
| `tests/dhcp.rs` | Integración del códec/estado DHCP: opciones, cotas, OFFER/REQUEST/ACK/NAK, renew/rebind y timers |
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

`netlink.rs` mantiene las cabeceras, `sockaddr_nl` y las constantes;
`netlink/socket.rs` concentra el registro global de puertos ligados (con `Drop`
y poda de `Weak`), bind y el despacho unicast/multicast; `queue.rs` y
`options.rs` aislan la cola acotada y las opciones booleanas. `KOBJECT_UEVENT`,
`ROUTE` y `GENERIC` comparten ese motor; `ROUTE` añade
`netlink/route.rs` con submódulos `route/{wire,route_wire,entries,inventory,
apply,request,route_request,tests}.rs`. Los modelos y el trait `RouteProvider`
viven en `inventory.rs`, las mutaciones y el estado global en `apply.rs`, y las
peticiones de rutas/vecinos en `route_request.rs`; el `kernel` instala su
provider y llama a `broadcast_route_*` en hotplug. El despacho de `ROUTE`
tolera padding de ceros tras el último mensaje y un último frame no alineado,
como Linux, pero un primer mensaje malformado devuelve `EINVAL`. Si crece
uevent, separa `netlink/uevent.rs` manteniendo `netlink.rs` como módulo raíz
que declara y reexporta.
- Mantén el parseo de cabeceras/atributos en el módulo común y las familias en
  submódulos.
- El único estado global es el registro de sockets ligados; toda alta tiene su
  baja en `Drop` y las entradas muertas se podan en cada operación.

### Un checksum nuevo

- La suma con pseudo-cabecera reutilizable vive en `checksum.rs`; el checksum
  específico de UDP/TCP, en `stack.rs`/`stack/tcp.rs`.

## Dónde van los tests

- **Unitarios**: en cada archivo, `#[cfg(test)] mod tests` (134 tests; 28 en
  `netlink/tests.rs`, 2 en `netlink/socket_tests.rs`, 2 en
  `netlink/generic_tests.rs`, 19 en `netlink/route/*_tests.rs`, 20 en
  `unix.rs`, 2 en `unix/addr_tests.rs`, 9 en `unix/seqpacket.rs`, 4 en
  `unix/groups_tests.rs` y 4 en `icmp.rs`).
- **Integración de la pila**: en `tests/` (`stack.rs`, `stack_icmp.rs`,
  `stack_ipv4.rs`, `tcp_stack.rs`, `tcp_stream.rs`, `tcp_server.rs`,
  `tcp_reliable.rs`) con `tests/support/mod.rs` como `NetDevice` fake, más
  `tests/dhcp.rs` sin red (86 tests; 220 en total).
  No requieren red real.
- **Fuzzing de parsers**: en la infraestructura de tests del workspace, no como
  código de producción en `src/`.
- Los tests pueden usar `unwrap()`/`expect()`; el código no-test no.
- Temporizadores TCP/ARP se dirigen con `poll()` (reloj real en kernel) o
  `poll_at(now_ms)`/`advance_time_ms()` en tests host.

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
- `stack.rs` ronda 745 líneas (bajo el duro de 800), `stack/icmp.rs` 345,
  `stack/tcp.rs` 790, `stack/tcp/server.rs` 404, `stack/tcp/segment.rs` 205,
  `stack/tcp/state/{mod,receive,send}.rs` 349/172/611,
  `stack/tcp/icmp_error.rs` 62, `dhcp.rs` ~740, `icmp.rs` 185,
  `netlink/socket.rs` 552, `netlink.rs` 397 y el resto de netlink por debajo
  del límite blando; los archivos nuevos de estado TCP quedan separados por
  responsabilidad (envío/recepción/conexión).
- `#[repr(C)]` para cabeceras ABI; tests de `size_of`/`offset_of` cuando
  aplique.
- Big-endian en los campos de red; netlink es little-endian.
- Errores tipados; sin `unwrap`/`expect`/`todo!`/`unimplemented!` fuera de
  tests.
- Documentación en español; identificadores y comentarios técnicos en inglés.
