# kernel-net — red de kernel

Pila IPv4 mínima y ladrillos de red del kernel: direcciones, checksum,
Ethernet/ARP/IPv4/UDP/TCP, ICMP echo y sockets ICMP (`SOCK_DGRAM` ping y
`SOCK_RAW`), caché ARP, máquina de estados TCP fiable (retransmisión/RTO, OOO, ventanas,
keepalive, `TIME_WAIT`), sockets, netdevice, loopback, netlink y un cliente
DHCP con renovación/rebinding. `NetStack<D>` los
conecta sobre un `NetDevice`; la pila no depende del scheduler ni de hardware.

Estado: parsers y cabeceras, checksum, ARP, IPv4/ICMP echo y sockets ICMP
(ping `SOCK_DGRAM` con id/comprobación de checksum del kernel y `SOCK_RAW` con
cabecera IP), loopback local para `127.0.0.0/8` y la IP propia, UDP, TCP activo y
servidor pasivo, `AF_UNIX` (stream/datagram/seqpacket), `NetStack`, DHCP puro
y netlink (`KOBJECT_UEVENT`/`ROUTE`/`GENERIC` mínimo con grupos, cola,
membresía, envío usuario-usuario, inventario/provider rtnetlink con loopback y
enlace Ethernet, dumps GETLINK/GETADDR/GETROUTE/GETNEIGH, mutaciones NEW/SET
de enlace y NEW/DEL de direcciones, rutas y vecinos, ACK/DONE correctos,
multicast de enlaces, direcciones, rutas y vecinos, y tolerancia a padding
final como Linux) implementados; 220 tests de host (134 unitarios y 86 de
integración).

| Página | Contenido |
|---|---|
| [docs/01-proposito.md](docs/01-proposito.md) | Propósito, alcance y capa de dependencias. |
| [docs/02-interfaz-publica.md](docs/02-interfaz-publica.md) | API pública por módulo y constantes de la pila. |
| [docs/03-estado.md](docs/03-estado.md) | Estado de cada protocolo y de la pila. |
| [docs/04-build-y-testing.md](docs/04-build-y-testing.md) | Comandos de test y smokes de red. |
| [docs/05-roadmap.md](docs/05-roadmap.md) | Próximos pasos de UDP/fragmentos, netlink/FIB, fuzzing y límites de v1. |
| [docs/06-licencia-y-referencias.md](docs/06-licencia-y-referencias.md) | Documentación relacionada, licencia y workspace. |
| [docs/README.md](docs/README.md) | Portal de documentación, mapa por tareas y estado. |

Licencia: doble GPL-3.0-or-later o comercial Kavrion - X - Xscriptor. Ver `LICENSE`, `LICENSE-GPL-3.0` y `COMMERCIAL.md`.

Workspace: parte del workspace de kernel; los crates entre repos usan dependencias `path` hermanas (`../kernel-*`).
