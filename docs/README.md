# kernel-net — documentación

## Propósito

Reunir los componentes de red del kernel que no dependen de hardware: tipos de
dirección, checksum, cabeceras y parsers Ethernet/ARP/IPv4/UDP/TCP, caché ARP,
máquina de estados TCP, tabla de sockets, trait de netdevice, loopback y
cabeceras netlink.

## Estado actual

Implementado y testeado en host (49 tests):

- direcciones IPv4/MAC, checksum RFC 1071 y cabeceras Ethernet/ARP/IPv4/UDP/TCP;
- caché ARP con expiración y capacidad;
- máquina de estados TCP de apertura/cierre (sin timers ni retransmisión);
- trait `Socket` y `SocketTable` con descriptores desde 3;
- trait `NetDevice`, flags y `LoopbackDevice`;
- cabeceras netlink, flags y alineación.

Placeholders o piezas que faltan:

- no hay pipeline RX/TX ni registro de protocolos;
- no hay ICMP, reensamblado IPv4 ni checksum UDP/TCP con pseudo-cabecera;
- no hay sockets UDP/TCP conectados ni wait queues;
- no hay driver de red (`virtio-net` pertenece a `kernel-drivers`);
- netlink solo tiene cabeceras, sin familias.

El crate declara `#![forbid(unsafe_code)]`, no usa crates externos y depende solo
de `kernel-abi` y `kernel-core`.

## Documentos

| Documento | Contenido |
|---|---|
| [`../README.md`](../README.md) | propósito, API pública, estado y próximos pasos |
| [`tecnica.md`](tecnica.md) | diseño por capas, formatos, errores y limitaciones |
| [`estructura.md`](estructura.md) | árbol, módulos, dónde añadir protocolos y límites |

## Por dónde empezar

1. Lee `../README.md` para el alcance y el estado.
2. Sigue el orden de dependencias: `addr` y `checksum`, después `ethernet`,
   `arp`, `ipv4`, `udp`/`tcp`, y por último `socket`, `netdev`, `loopback` y
   `netlink`.
3. Lee `tecnica.md` §1 para entender que son módulos independientes, no una
   pila conectada.
4. Antes de añadir un protocolo o un socket, lee `estructura.md` §"Dónde añadir
   código nuevo".

## Build y tests

Desde la raíz del workspace:

```bash
cargo test -p kernel-net
cargo check -p kernel-net
```

Los tests son unitarios y viven en cada módulo; no hay carpeta `tests/` local.
La integración de red de extremo a extremo corresponde a `kernel-tests` cuando
exista.

## Límites

- Sin hardware: ni MMIO, PCI, DMA, interrupciones ni drivers.
- Sin syscalls, proceso, scheduler ni wait queues: eso es de `kernel`.
- Sin herramientas de usuario (DHCP, DNS, TLS): quedan fuera del kernel.
- Sin `unsafe` ni crates externos.
- Sin estado global mutable: las tablas y cachés las posee el llamador.
