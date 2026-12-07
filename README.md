# kernel-net — red de kernel

## Propósito

`kernel-net` contiene los ladrillos de la pila de red de kernel: direcciones,
checksum, cabeceras Ethernet/ARP/IPv4/UDP/TCP, caché ARP, esqueleto de la
máquina de estados TCP, tabla de sockets, abstracción de netdevice, loopback y
cabeceras netlink. El objetivo es llegar a una pila IPv4 mínima que permita a
`pacman` descargar y verificar paquetes.

## Capa

Segunda capa de servicios. Depende solo de `kernel-abi` y `kernel-core`. No contiene
`unsafe`. `no_std` + `alloc` cuando no se compila en tests.

## Interfaz pública

- `addr`: `Ipv4Addr` y `MacAddr` con `parse`, `FromStr`, `Display`, octetos,
  conversión a `u32` y predicados (`is_loopback`, `is_broadcast`,
  `is_multicast`, `is_unicast`, `is_local`).
- `checksum`: `internet_checksum`, `verify_checksum`, `carry_fold`.
- `ethernet`: `EthernetHeader` (`parse`, `write_to`, `build`) y EtherTypes.
- `arp`: `ArpPacket`, `ArpOperation`, `ArpEntry` y `ArpCache` con timeout y
  capacidad.
- `ipv4`: `Ipv4Header` (`parse`, `write_to`, `compute_checksum`),
  `verify_header_checksum` y protocolos.
- `udp`: `UdpHeader` con validación de longitudes.
- `tcp`: `TcpHeader`, `TcpState`, `TcpEvent` y `TcpConnection`.
- `socket`: trait `Socket`, `SocketAddr`, `AddressFamily`, `SocketType` y
  `SocketTable` con descriptores desde 3.
- `netdev`: trait `NetDevice` y `NetdevFlags`.
- `loopback`: `LoopbackDevice` con MTU 65536, cola acotada y `set_up`.
- `netlink`: `NlMsgHeader`, `NlMsgFlags`, `NetlinkMessage`, `NlAttrHeader` y
  alineación.

## Dependencias

```
kernel-net -> kernel-abi, kernel-core
```

Sin crates externos.

## Estado

- Parsers y builders de cabeceras: implementados y testeados.
- Checksum RFC 1071: implementado con vector conocido.
- Caché ARP: inserción, refresco, expiración y desalojo del más antiguo.
- TCP: máquina de estados de apertura/cierre e `EPROTO` para transiciones
  ilegales; sin retransmisión, ventanas ni timers.
- Sockets: trait y tabla de descriptores; no hay implementaciones UDP/TCP
  conectadas todavía.
- Loopback: cola en memoria funcional; no hay envío real a la pila.
- netlink: solo cabecera y validación de longitudes; sin familias registradas.

## Cómo probar

```bash
cargo test -p kernel-net
cargo check -p kernel-net
```

## Próximos pasos

1. Conectar loopback con IPv4/ICMP (ping local).
2. Implementar checksum UDP/TCP con pseudo-cabecera.
3. Sockets UDP/TCP sobre `SocketTable` y wait queues.
4. Retransmisión TCP con RTO/backoff y ventana simple.
5. ARP request/reply sobre un `NetDevice` real (virtio-net).
6. netlink: `KOBJECT_UEVENT` y `ROUTE` con atributos.
7. Fuzzing de los parsers ARP/IPv4/TCP.

## License

GPL-3.0-or-later. Copyright (C) 2026 xscriptor <x@xscriptor.com>. See `LICENSE`.

## Workspace

This repository is part of the Kavrion kernel workspace. Cross-repo crates use
sibling path dependencies (`../kernel-*`); check out the full workspace to build.
