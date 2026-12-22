# kernel-net — documentación técnica

**Versión:** 0.9 · **Estado:** pila IPv4 con ARP (reloj real/reintentos), ICMP
echo y errores, UDP y TCP cliente/servidor fiable (retransmisión/RTO, OOO,
ventana de recepción dinámica y respeto/`window scale` del peer, congestión
mínima, keepalive, `TIME_WAIT`, cola de envío) y actualizaciones de ventana al
drenar, `AF_UNIX` stream/datagram/seqpacket con credenciales,
grupos suplementarios y derechos por segmento o mensaje, ICMP ping/raw
(`SOCK_DGRAM`/`SOCK_RAW`), loopback local, netlink con grupos/cola/envío
usuario-usuario, `NETLINK_ROUTE` de laboratorio con inventario
loopback/Ethernet, dumps GETLINK/GETADDR/GETROUTE/GETNEIGH, mutaciones
NEW/SET de enlace y NEW/DEL de dirección/ruta/vecino, ACK/DONE, multicast de
enlaces/direcciones/rutas/vecinos y tolerancia a padding final como Linux,
`NETLINK_GENERIC` mínimo (solo controlador) y un cliente DHCP con
renovación/rebinding; 220 tests de host (134 unitarios y 86 de integración).

Este archivo es el índice de la documentación técnica. El contenido de diseño
vive en `docs/tecnica/`, una página por tema; cada página conserva la
numeración original de secciones.

## Páginas

| Página | Qué contiene |
|---|---|
| [`tecnica/01-arquitectura-formatos.md`](tecnica/01-arquitectura-formatos.md) | §1 Arquitectura, §2 Módulos, §3 Direcciones y §4 Checksum. |
| [`tecnica/02-ethernet-arp-ipv4.md`](tecnica/02-ethernet-arp-ipv4.md) | §5 Ethernet y ARP y §6 IPv4 e ICMP. |
| [`tecnica/03-udp-tcp.md`](tecnica/03-udp-tcp.md) | §7 UDP y TCP: cabeceras y máquina de estados. |
| [`tecnica/04-stack-dhcp.md`](tecnica/04-stack-dhcp.md) | §8 Pila IPv4: `poll`, UDP, TCP cliente y servidor, y cliente DHCP. |
| [`tecnica/05-sockets-netdev-netlink.md`](tecnica/05-sockets-netdev-netlink.md) | §9 Sockets, netdevice y loopback, y §10 netlink. |
| [`tecnica/06-tests-limites-seguridad.md`](tecnica/06-tests-limites-seguridad.md) | §11 Tests, §12 Limitaciones y §13 Dependencias y seguridad. |

## Regla de lectura

1. Abre la página del tema que necesites; las referencias `§N` de otras páginas
   apuntan a la numeración original que se conserva en cada archivo.
2. Para localizar un cambio por tarea, usa el mapa de [`README.md`](README.md).
3. Para saber en qué archivo vive el código, usa [`estructura.md`](estructura.md).

## Navegación

- [`README.md`](README.md): portal, inventario y mapa por tareas.
- [`estructura.md`](estructura.md): árbol del crate y reglas de dependencia.
- Páginas de dominio: [01](tecnica/01-arquitectura-formatos.md),
  [02](tecnica/02-ethernet-arp-ipv4.md), [03](tecnica/03-udp-tcp.md),
  [04](tecnica/04-stack-dhcp.md), [05](tecnica/05-sockets-netdev-netlink.md) y
  [06](tecnica/06-tests-limites-seguridad.md).
