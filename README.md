# kernel-net — red de kernel

Pila IPv4 mínima y ladrillos de red del kernel: direcciones, checksum,
Ethernet/ARP/IPv4/UDP/TCP, caché ARP, máquina de estados TCP, sockets,
netdevice, loopback, netlink y un núcleo de cliente DHCP. `NetStack<D>` los
conecta sobre un `NetDevice`; la pila no depende del scheduler ni de hardware.

Estado: parsers y cabeceras, checksum, ARP, IPv4/ICMP echo, UDP, TCP activo y
servidor pasivo, `AF_UNIX` (stream/datagram/seqpacket), `NetStack`, DHCP puro
y netlink (`KOBJECT_UEVENT`/`ROUTE`/`GENERIC` mínimo con grupos, cola,
membresía, envío usuario-usuario, inventario/provider rtnetlink con loopback,
rutas, vecinos, peticiones GET/NEW/SET/DEL, ACK/DONE correctos y multicast de
enlaces, direcciones, rutas y vecinos) implementados; 182 tests de host (125
unitarios y 57 de integración).

| Página | Contenido |
|---|---|
| [docs/01-proposito.md](docs/01-proposito.md) | Propósito, alcance y capa de dependencias. |
| [docs/02-interfaz-publica.md](docs/02-interfaz-publica.md) | API pública por módulo y constantes de la pila. |
| [docs/03-estado.md](docs/03-estado.md) | Estado de cada protocolo y de la pila. |
| [docs/04-build-y-testing.md](docs/04-build-y-testing.md) | Comandos de test y smokes de red. |
| [docs/05-roadmap.md](docs/05-roadmap.md) | Próximos pasos de TCP, DHCP, IPv6 y fuzzing. |
| [docs/06-licencia-y-referencias.md](docs/06-licencia-y-referencias.md) | Documentación relacionada, licencia y workspace. |
| [docs/README.md](docs/README.md) | Portal de documentación, mapa por tareas y estado. |

Licencia: doble GPL-3.0-or-later o comercial Kavrion - X - Xscriptor. Ver `LICENSE`, `LICENSE-GPL-3.0` y `COMMERCIAL.md`.

Workspace: parte del workspace de kernel; los crates entre repos usan dependencias `path` hermanas (`../kernel-*`).
