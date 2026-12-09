# kernel-net — estructura

## Árbol

```text
kernel-net/
├── Cargo.toml            # crate no_std; deps kernel-abi y kernel-core
├── LICENSE
├── NOTICE
├── README.md             # propósito, API y estado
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
│   ├── stack.rs          # NetStack: ARP, IPv4, ICMP, UDP y demux TCP
│   ├── stack/
│   │   └── tcp.rs        # estado por puerto, handshake, dados y checksum
│   ├── socket.rs         # trait Socket y SocketTable
│   ├── netdev.rs         # trait NetDevice y flags
│   ├── loopback.rs       # LoopbackDevice
│   └── netlink.rs        # nlmsghdr, nlattr y alineación
├── tests/
│   ├── support/
│   │   └── mod.rs        # NetDevice fake y helpers de frames
│   ├── stack.rs          # ARP, ICMP, UDP y API de NetStack
│   ├── stack_ipv4.rs     # IPv4, checksum, gateway y broadcast
│   └── tcp_stack.rs      # handshake, datos, FIN/RST y checksum TCP
└── docs/
    ├── README.md         # índice y estado
    ├── tecnica.md        # diseño y limitaciones
    └── estructura.md     # este documento
```

No hay `benches/` ni `examples/`. Los tests unitarios viven en cada módulo con
`#[cfg(test)] mod tests`; los de integración, en `tests/`, comparten
`tests/support/mod.rs` como `NetDevice` fake.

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
| `src/stack.rs` | `NetStack<D>`: configuración, `poll`, resolución ARP, ICMP echo reply, colas UDP, puertos y despacho TCP |
| `src/stack/tcp.rs` | `TcpConnectionState` por puerto, ISN/MSS, ACK, FIN/RST y checksum con pseudo-cabecera |
| `src/socket.rs` | Trait `Socket`, `SocketAddr` y tabla de descriptores |
| `src/netdev.rs` | Trait `NetDevice` y `NetdevFlags` |
| `src/loopback.rs` | Implementación en memoria de `NetDevice` |
| `src/netlink.rs` | Cabeceras netlink, flags, atributos y alineación |
| `tests/support/mod.rs` | `NetDevice` fake con cola de envío/recepción y constructores de frames |
| `tests/stack.rs` | Integración de ARP, ICMP, UDP y API pública de `NetStack` |
| `tests/stack_ipv4.rs` | Integración de IPv4, checksums, gateway y broadcast |
| `tests/tcp_stack.rs` | Integración del cliente TCP: handshake, datos, MSS, FIN/RST y checksum |
| `README.md` | Resumen y comandos |
| `docs/README.md` | Índice y estado |
| `docs/tecnica.md` | Diseño, formatos y limitaciones |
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
├── stack         -> addr, arp, checksum, ethernet, ipv4, netdev, udp, stack/tcp
├── stack/tcp     -> addr, checksum, ipv4, netdev, tcp
├── socket        -> addr, kernel-abi, kernel-core
├── netdev        -> addr, kernel-core
├── loopback      -> netdev, addr, kernel-core (SpinLock)
└── netlink       -> kernel-core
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

### Un `NetDevice` nuevo

- La implementación real (virtio-net, e1000, ...) se compone en `kernel`, que
  implementa el trait de este crate. `kernel/src/virtio_net.rs` es el ejemplo
  actual; aquí solo se define el contrato y un fake de test.
- Si el trait necesita un método nuevo, añádelo con implementación por defecto
  (`NotSupported`) para no romper implementaciones existentes.
- Un driver de red no debe importar `stack`: la pila recibe el `NetDevice` por
  `Arc`.

### Una familia netlink

- Si crece, convierte `netlink.rs` en `netlink/mod.rs` + `netlink/route.rs`,
  `netlink/uevent.rs`, etc. `mod.rs` solo declara y despacha.
- Mantén el parseo de cabeceras/atributos en el módulo común y las familias en
  submódulos.
- No registres familias globales sin un plan de ciclo de vida.

### Un checksum nuevo

- La suma con pseudo-cabecera reutilizable vive en `checksum.rs`; el checksum
  específico de UDP/TCP, en `stack.rs`/`stack/tcp.rs`.

## Dónde van los tests

- **Unitarios**: en cada archivo, `#[cfg(test)] mod tests` (49 tests).
- **Integración de la pila**: en `tests/` (`stack.rs`, `stack_ipv4.rs`,
  `tcp_stack.rs`) con `tests/support/mod.rs` como `NetDevice` fake (34 tests;
  83 en total). No requieren red real.
- **Fuzzing de parsers**: en la infraestructura de tests del workspace, no como
  código de producción en `src/`.
- Los tests pueden usar `unwrap()`/`expect()`; el código no-test no.

## Qué no debe entrar

- Drivers, MMIO, PCI, DMA, interrupciones o acceso a hardware: `kernel` (driver)
  o `kernel-drivers` (contratos).
- Números de syscall, tablas de errno o estructuras ABI de usuario:
  `kernel-abi`.
- Procesos, scheduler, señales, wait queues o bloqueo: `kernel`.
- DHCP, DNS, TLS, herramientas de red o captura de paquetes: userland.
- Crates externos (`smoltcp`, `pnet`, etc.) o `unsafe`.
- Estado global mutable o tablas de sockets globales sin dueño.
- Copias de cabeceras Linux completas que no se usen.

## Límites y convenciones

- Límite blando de 600 líneas y duro de 800. Al superarlo, divide por
  responsabilidad (`stack/`, `udp/`, `tcp/`, `netlink/`) con `mod.rs` que solo
  declare y reexporte.
- `stack.rs` ronda 525 líneas y `stack/tcp.rs` 624; ambos quedan por debajo del
  límite duro. Si crece TCP, el corte natural es `stack/tcp/{state,segment}.rs`.
- `#[repr(C)]` para cabeceras ABI; tests de `size_of`/`offset_of` cuando
  aplique.
- Big-endian en los campos de red; netlink es little-endian.
- Errores tipados; sin `unwrap`/`expect`/`todo!`/`unimplemented!` fuera de
  tests.
- Documentación en español; identificadores y comentarios técnicos en inglés.
