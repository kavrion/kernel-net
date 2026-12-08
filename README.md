# kernel-net — red de kernel

## Propósito

`kernel-net` contiene los ladrillos de la pila de red de kernel: direcciones,
checksum, cabeceras Ethernet/ARP/IPv4/UDP/TCP, caché ARP, esqueleto de la
máquina de estados TCP, tabla de sockets, abstracción de netdevice, loopback y
cabeceras netlink. El objetivo a medio plazo es una pila IPv4 mínima que permita
a `pacman` descargar y verificar paquetes.

Hoy son módulos independientes y testeables en host; todavía no hay un pipeline
de recepción/transmisión ni un stack conectado a un driver.

## Capa y dependencias

- Capa: servicios de red.
- Depende solo de `kernel-abi` (errno) y `kernel-core` (`KernelError`,
  `KernelResult`, `SpinLock`).
- Sin crates externos.
- `no_std` + `alloc` fuera de tests.
- Sin `unsafe`: el crate declara `#![forbid(unsafe_code)]`.
- Consumido por `kernel`, que lo reexporta como `kernel::net`.

## Interfaz pública

- `addr`: `Ipv4Addr` y `MacAddr` con `parse`, `FromStr`, `Display`, octetos,
  conversión a `u32` y predicados (`is_loopback`, `is_broadcast`,
  `is_multicast`, `is_unicast`, `is_local`).
- `checksum`: `internet_checksum`, `verify_checksum`, `carry_fold`.
- `ethernet`: `EthernetHeader` (`parse`, `write_to`, `build`) y EtherTypes.
- `arp`: `ArpPacket`, `ArpOperation`, `ArpEntry` y `ArpCache` con timeout y
  capacidad.
- `ipv4`: `Ipv4Header` (`parse`, `write_to`, `compute_checksum`),
  `verify_header_checksum`, protocolos y detección de fragmentos.
- `udp`: `UdpHeader` con validación de longitudes.
- `tcp`: `TcpHeader`, `TcpState`, `TcpEvent` y `TcpConnection`.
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
- UDP: cabecera y longitudes; sin checksum con pseudo-cabecera.
- TCP: máquina de estados de apertura/cierre e `EPROTO` para transiciones
  ilegales; sin retransmisión, ventanas ni timers.
- Sockets: trait y tabla de descriptores; no hay implementaciones UDP/TCP
  conectadas a la pila ni wait queues.
- Netdevice: trait y flags; solo `LoopbackDevice` como implementación.
- Loopback: cola en memoria funcional; no inyecta en IPv4/ICMP.
- netlink: solo cabecera, alineación y validación de longitudes; sin familias
  registradas.
- ICMP no está implementado; `IPPROTO_ICMP` es solo una constante.
- 49 tests de host, repartidos por módulo.

## Cómo probar

Desde la raíz del workspace:

```bash
cargo test -p kernel-net
cargo check -p kernel-net
```

No hay carpeta `tests/` en este repo; los tests unitarios viven en cada módulo.
Los e2e de red, cuando existan, van en `kernel-tests`.

## Próximos pasos

1. Conectar loopback con IPv4/ICMP (ping local).
2. Implementar checksum UDP/TCP con pseudo-cabecera.
3. Sockets UDP/TCP sobre `SocketTable` y wait queues.
4. Retransmisión TCP con RTO/backoff y ventana simple.
5. ARP request/reply sobre un `NetDevice` real (virtio-net).
6. netlink: `KOBJECT_UEVENT` y `ROUTE` con atributos.
7. Fuzzing de los parsers ARP/IPv4/TCP.

## Documentación

- [`docs/README.md`](docs/README.md): índice y estado.
- [`docs/tecnica.md`](docs/tecnica.md): diseño por capas, formatos y
  limitaciones.
- [`docs/estructura.md`](docs/estructura.md): árbol, responsabilidades y dónde
  añadir un protocolo o un driver.
## Licencia

GPL-3.0-or-later. Copyright (C) 2026 xscriptor <x@xscriptor.com>. Ver `LICENSE`.

## Workspace

Este repositorio forma parte del workspace de kernel. Los crates cruzan a otros
repos con dependencias `path` hermanas (`../kernel-*`); para construir hay que
tener el workspace completo.
