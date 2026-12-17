# Propósito y capa

Detalle canónico: [`tecnica/01-arquitectura-formatos.md`](tecnica/01-arquitectura-formatos.md)
§1-§2 y [`estructura.md`](estructura.md).

`kernel-net` contiene la pila IPv4 mínima y los ladrillos de red del kernel:
direcciones, checksum, cabeceras Ethernet/ARP/IPv4/UDP/TCP, caché ARP,
máquina de estados TCP, tabla de sockets, abstracción de netdevice, loopback,
netlink (`KOBJECT_UEVENT`, `ROUTE` de laboratorio y `GENERIC` mínimo) y un
núcleo de cliente DHCP. `NetStack<D>` conecta esas piezas
sobre un `NetDevice`: resuelve ARP, responde a ICMP echo, entrega datagramas
UDP y mantiene conexiones TCP activas y pasivas (`listen`/`accept`). El núcleo
DHCP es lógica pura: codifica/decodifica mensajes y consume OFFER/ACK sin
sockets ni temporizadores. El objetivo a medio plazo es una pila que permita a
`pacman` descargar y verificar paquetes.

La pila no depende del scheduler ni de hardware: el llamador la drena con
`poll` y el bloqueo vive en `kernel`, que la envuelve en el módulo `net`.

## Capa y dependencias

- Capa: servicios de red.
- Depende solo de `kernel-abi` (errno) y `kernel-core` (`KernelError`,
  `KernelResult`, `SpinLock`).
- Sin crates externos.
- `no_std` + `alloc` fuera de tests.
- Sin `unsafe`: el crate declara `#![forbid(unsafe_code)]`.
- Consumido por `kernel`, que reexporta el crate como `kernel::net_api`; el
  módulo local `kernel::net` añade la pila global y los sockets del ABI.
