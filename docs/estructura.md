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
│   ├── socket.rs         # trait Socket y SocketTable
│   ├── netdev.rs         # trait NetDevice y flags
│   ├── loopback.rs       # LoopbackDevice
│   └── netlink.rs        # nlmsghdr, nlattr y alineación
└── docs/
    ├── README.md         # índice y estado
    ├── tecnica.md        # diseño y limitaciones
    └── estructura.md     # este documento
```

No hay `tests/`, `benches/` ni `examples/`. Cada módulo incluye sus tests en
`#[cfg(test)] mod tests`.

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
| `src/socket.rs` | Trait `Socket`, `SocketAddr` y tabla de descriptores |
| `src/netdev.rs` | Trait `NetDevice` y `NetdevFlags` |
| `src/loopback.rs` | Implementación en memoria de `NetDevice` |
| `src/netlink.rs` | Cabeceras netlink, flags, atributos y alineación |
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
├── socket        -> addr, kernel-abi, kernel-core
├── netdev        -> addr, kernel-core
├── loopback      -> netdev, addr, kernel-core (SpinLock)
└── netlink       -> kernel-core
```

Regla: sin ciclos. `addr` y `checksum` son la base; `socket`/`netdev`/`loopback`
no deben importar `tcp`/`udp` para evitar acoplar transporte y descriptor.

## Dónde añadir código nuevo

### Un protocolo nuevo (ICMP, IGMP, ...)

1. Crea `src/<protocolo>.rs` con el parser/builder puro y sus errores.
2. Si solo es formato, no necesita tocar `ipv4.rs`; si necesita despacho por
   `protocol`, añade una función pura de clasificación o un futuro módulo
   `stack.rs` que reciba el payload y lo enrute.
3. Declara el módulo y reexporta solo los tipos públicos en `lib.rs`.
4. Añade tests de host: caso válido, truncado, longitud inválida, checksum (si
   aplica) y roundtrip.
5. No añadas hardware ni syscalls: el protocolo recibe bytes y devuelve bytes o
   un evento.

### Un socket de transporte (UDP/TCP conectado)

1. Implementa el trait `Socket` en el módulo del transporte o en un submódulo
   (`udp/socket.rs`, `tcp/socket.rs`) si el archivo crece.
2. Reutiliza `SocketTable`; no crees otra tabla de descriptores.
3. El bloqueo, las wait queues y la traducción a syscalls pertenecen a
   `kernel`, no a este crate. Aquí solo se expone `poll_readable`/
   `poll_writable` y las operaciones no bloqueantes.
4. Los tests de host usan un socket de prueba o el loopback; no requieren red
   real.

### Un `NetDevice` nuevo

- La implementación real (virtio-net, e1000, ...) va en `kernel-drivers`, que
  implementa el trait de este crate. Aquí solo se define el contrato y, si
  hace falta, un mock de test.
- Si el trait necesita un método nuevo, añádelo con implementación por defecto
  (`NotSupported`) para no romper implementaciones existentes.

### Una familia netlink

- Si crece, convierte `netlink.rs` en `netlink/mod.rs` + `netlink/route.rs`,
  `netlink/uevent.rs`, etc. `mod.rs` solo declara y despacha.
- Mantén el parseo de cabeceras/atributos en el módulo común y las familias en
  submódulos.
- No registres familias globales sin un plan de ciclo de vida.

### Un checksum nuevo (UDP/TCP con pseudo-cabecera)

- Puede vivir en `checksum.rs` si es reutilizable (suma de pseudo-cabecera) o en
  el módulo del transporte si es específico.

## Dónde van los tests

- **Unitarios**: en cada archivo, `#[cfg(test)] mod tests`; es el modelo actual
  (49 tests).
- **Integración de capas**: cuando exista, en `kernel-tests` o en un futuro
  `tests/` de este repo si solo usa APIs públicas; hoy no hay carpeta local.
- **Fuzzing de parsers**: en la infraestructura de tests del workspace, no como
  código de producción en `src/`.
- Los tests pueden usar `unwrap()`/`expect()`; el código no-test no.

## Qué no debe entrar

- Drivers, MMIO, PCI, DMA, interrupciones o acceso a hardware: `kernel-drivers`.
- Números de syscall, tablas de errno o estructuras ABI de usuario:
  `kernel-abi`.
- Procesos, scheduler, señales, wait queues o bloqueo: `kernel`.
- DHCP, DNS, TLS, herramientas de red o captura de paquetes: userland.
- Crates externos (`smoltcp`, `pnet`, etc.) o `unsafe`.
- Estado global mutable o tablas de sockets globales sin dueño.
- Copias de cabeceras Linux completas que no se usen.

## Límites y convenciones

- Límite blando de 600 líneas y duro de 800. Al superarlo, divide por
  responsabilidad (`udp/`, `tcp/`, `netlink/`) con `mod.rs` que solo declare y
  reexporte.
- `#[repr(C)]` para cabeceras ABI; tests de `size_of`/`offset_of` cuando
  aplique.
- Big-endian en los campos de red; netlink es little-endian.
- Errores tipados; sin `unwrap`/`expect`/`todo!`/`unimplemented!` fuera de
  tests.
- Documentación en español; identificadores y comentarios técnicos en inglés.
