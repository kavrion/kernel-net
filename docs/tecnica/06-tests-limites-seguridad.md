# Tests, límites y seguridad

Parte de la [documentación técnica](../tecnica.md) de kernel-net.

## 11. Tests

| Módulo o archivo | Tests | Cubre |
|---|---:|---|
| `addr` | 5 | parseo/Display IPv4 y MAC, clasificación, casos inválidos |
| `checksum` | 4 | vector conocido, corrupción, longitud impar, degenerados |
| `ethernet` | 3 | roundtrip, buffers cortos, layout |
| `arp` | 6 | caché, expiración, capacidad, paquete, layout |
| `ipv4` | 6 | versión/IHL/longitudes, checksum, fragmentos |
| `udp` | 3 | roundtrip y longitudes inválidas |
| `tcp` | 8 | apertura/cierre activo y pasivo, `EPROTO`, cabecera |
| `unix` | 20 | pares stream/datagram, EOF/shutdown, pathname/abstract, `listen`/`accept`, backlog, `send_to`, credenciales por segmento y datagrama, y no-bloqueo |
| `unix/addr_tests` | 2 | `sockaddr_un` sin NUL final, NUL embebido, límite de `sun_path`, UTF-8 y `bind`/`connect` sin NUL en stream y datagram |
| `unix/seqpacket` | 9 | límites de mensaje, truncado, metadata/credenciales/derechos, backpressure, `EMSGSIZE`, shutdown/cierre, pares y pathname/abstract, `listen`/`connect`/`accept`, backlog y errores de estado/tipo |
| `socket` | 3 | alta/baja de descriptores, `EMFILE`, `EBADF` |
| `netdev` | 1 | flags y valores Linux |
| `loopback` | 5 | MTU, roundtrip, cola, down, límite |
| `netlink` | 43 | longitudes/alineación/atributos, `sockaddr_nl`, bind 1/2/3 y duplicados, snapshot, unicast, multicast, colas llenas, cierre, metadatos, credenciales de origen, membresía y `peek_len`; rtnetlink: constantes/layout, loopback por defecto, GETLINK/GETADDR/GETROUTE, NEW/SETLINK, NEW/DELADDR, provider mutable/solo lectura, overlay loopback, atributos estándar, validación y hotplug multicast |
| `tests/stack.rs` | 16 | ARP, ICMP, UDP, puertos, colas y acceso a la pila |
| `tests/stack_ipv4.rs` | 7 | IPv4, checksum, broadcast/gateway y descarte |
| `tests/tcp_stack.rs` | 11 | handshake, datos, MSS, FIN/RST, checksum y límites |
| `tests/tcp_server.rs` | 12 | listen/accept, SYN_RECEIVED, datos, FIN/RST, backlog y handles |
| `tests/dhcp.rs` | 11 | DISCOVER/OFFER/REQUEST/ACK/NAK, opciones, cotas y estados |
| **Total** | **175** | 118 unitarios + 57 de integración |

Los unitarios viven en `#[cfg(test)] mod tests` dentro de cada módulo. La
integración de la pila usa `tests/support/mod.rs` como `NetDevice` fake y no
requiere hardware ni red real; `tests/dhcp.rs` prueba el códec/estado puro con
helpers propios.

## 12. Limitaciones

- Una sola interfaz y configuración estática; sin rutas ni DHCP/DNS aplicado.
  El módulo `dhcp` solo calcula el estado/lease, no modifica `NetConfig`.
- Sin reensamblado de fragmentos IPv4; los fragmentos se descartan.
- ICMP solo echo reply; sin errores ICMP.
- UDP sin checksum de salida; cola acotada con descarte del más antiguo.
- TCP activo y pasivo (`listen`/`accept`), pero sin retransmisión, RTO,
  temporizadores, ventana dinámica ni reensamblado fuera de orden. Un `send`
  acepta un MSS. El backlog es fijo por listener, no hay SYN cookies y no hay
  `TIME_WAIT` temporizado.
- DHCP solo cliente (DISCOVER/OFFER/REQUEST/ACK/NAK); sin renovación,
  rebinding, relay, servidor ni timers.
- Sin IPv6, NAT, netfilter, DNS aplicado ni TLS (parte de userland o fuera de
  v1).
- netlink reproduce el inventario de dispositivos al bind del grupo 1 de
  `KOBJECT_UEVENT` desde `kernel`; `NETLINK_ROUTE` sirve un inventario
  loopback/provider (`lo`, `127.0.0.1/8`, `::1/128`), peticiones
  GET/NEW/SET/DEL y broadcast hotplug por API, pero no modela rutas
  (`RTM_GETROUTE` vacío) ni `NETLINK_PKTINFO`; la cola descarta el mensaje
  nuevo al llenarse y no hay filtros BPF reales (el kernel valida y acepta
  `SO_ATTACH_FILTER` como no-op y el filtrado se hace en userspace).
  `SOL_NETLINK` cubre
  `NETLINK_ADD_MEMBERSHIP`/`DROP_MEMBERSHIP`/`LIST_MEMBERSHIPS`.
  `KOBJECT_UEVENT` está limitado a los grupos 1, 2 y 3; Linux expone más bits
  de grupo pero udev/systemd solo usan esos.
- `AF_UNIX` en este crate no materializa inodos VFS para pathnames (el kernel
  crea el nodo `S_IFSOCK` en el VFS al hacer `bind`); no guarda credenciales
  por escritura en streams (solo en datagramas, mensajes seqpacket y en el
  `Ucred` de peer conocido) y los derechos `SCM_RIGHTS` son handles opacos de
  `kernel-net` cuya propiedad y limpieza viven en el wrapper de `kernel`.
  `SOCK_SEQPACKET` está soportado en `AF_UNIX` (conexión, límites de mensaje,
  truncado, credenciales/derechos por mensaje y cierre/EOF), pero no existen
  sockets seqpacket para `AF_INET` y las colas tienen topes fijos sin
  `SO_SNDBUF`/`SO_RCVBUF` dinámicos. Los pathnames aceptan `sockaddr_un` sin
  NUL final; el registro sigue siendo el espacio de nombres del kernel (sin
  inodo VFS).

## 13. Dependencias y seguridad

```text
kernel-net -> kernel-abi, kernel-core
```

- Sin crates externos.
- `#![forbid(unsafe_code)]`: no hay `unsafe` en el crate.
- Errores tipados (`KernelError`) y `errno` de `kernel-abi`; no se define una
  tabla de syscalls aquí.
- Los buffers son del llamador; los parsers validan longitudes antes de cortar
  y devuelven `InvalidArgument`/`Corrupted`/`NotSupported` según el caso.
- La pila copia los payloads a `Vec` en recepción y los encola con límites
  explícitos; no mantiene referencias al buffer del dispositivo.
