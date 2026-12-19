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
| `icmp` | 4 | cabecera echo, checksum, id/seq y reescritura de ping socket |
| `udp` | 3 | roundtrip y longitudes inválidas |
| `tcp` | 8 | apertura/cierre activo y pasivo, `EPROTO`, cabecera |
| `unix` | 20 | pares stream/datagram, EOF/shutdown, pathname/abstract, `listen`/`accept`, backlog, `send_to`, credenciales por segmento y datagrama, y no-bloqueo |
| `unix/addr_tests` | 2 | `sockaddr_un` sin NUL final, NUL embebido, límite de `sun_path`, UTF-8 y `bind`/`connect` sin NUL en stream y datagram |
| `unix/seqpacket` | 9 | límites de mensaje, truncado, metadata/credenciales/derechos, backpressure, `EMSGSIZE`, shutdown/cierre, pares y pathname/abstract, `listen`/`connect`/`accept`, backlog y errores de estado/tipo |
| `unix/groups_tests` | 4 | grupos suplementarios por `socketpair`, stream y seqpacket; peer desconocido y datagram connect |
| `socket` | 3 | alta/baja de descriptores, `EMFILE`, `EBADF` |
| `netdev` | 1 | flags y valores Linux |
| `loopback` | 5 | MTU, roundtrip, cola, down, límite |
| `netlink` | 51 | longitudes/alineación/atributos, `sockaddr_nl`, bind 1/2/3 y duplicados, snapshot, unicast, multicast, colas llenas, cierre, metadatos, credenciales de origen, membresía, `peek_len`, `peek_message`, opciones booleanas `SOL_NETLINK` y controlador `NETLINK_GENERIC`; rtnetlink: constantes/layout, loopback con rutas, GETLINK/GETADDR/GETROUTE/GETNEIGH con filtros y ACK/DONE, NEW/SETLINK, NEW/DELADDR, NEW/DELROUTE, NEW/DELNEIGH, provider mutable/solo lectura, overlay loopback, Ethernet sin `IFLA_LINKINFO`, atributos estándar, validación, padding de ceros final y multicast de enlaces/direcciones/rutas/vecinos |
| `tests/stack.rs` | 16 | ARP, ICMP, UDP, puertos, colas y acceso a la pila |
| `tests/stack_icmp.rs` | 9 | ping `SOCK_DGRAM` (id/checksum/reply), filtrado por id/checksum, truncado, raw con cabecera IP y filtro de bind, loopback `127.0.0.1`/IP propia y errores |
| `tests/stack_ipv4.rs` | 7 | IPv4, checksum, broadcast/gateway y descarte |
| `tests/tcp_stack.rs` | 11 | handshake, datos, MSS, FIN/RST, checksum, reensamblado OOO y límites |
| `tests/tcp_stream.rs` | 3 | flujo > 64 KiB con ventana de recepción dinámica, ACK parcial sin avanzar `rcv_nxt`, actualización de ventana al drenar, `tcp_peek` sin consumir y datos en `FinWait1` |
| `tests/tcp_server.rs` | 12 | listen/accept, SYN_RECEIVED, datos, FIN/RST, backlog y handles |
| `tests/tcp_reliable.rs` | 12 | retransmisión SYN/datos/FIN con RTO y backoff, timeout, ventana del peer y reapertura, ventana cero, reensamblado fuera de orden, cierre activo/`TIME_WAIT`, `RST`, keepalive, ICMP unreachable, window scale y retransmisión rápida |
| `tests/dhcp.rs` | 16 | DISCOVER/OFFER/REQUEST/ACK/NAK, opciones 58/59, renovación, rebinding, NAK y timers |
| **Total** | **220** | 134 unitarios + 86 de integración |

Los unitarios viven en `#[cfg(test)] mod tests` dentro de cada módulo. La
integración de la pila usa `tests/support/mod.rs` como `NetDevice` fake y no
requiere hardware ni red real; `tests/dhcp.rs` prueba el códec/estado puro con
helpers propios.

Validación local vigente: `cargo test` del workspace, clippy para host y UEFI
y `cargo fmt` pasan sin errores. En QEMU/OVMF/KVM con la imagen instalada se
descargaron y subieron por HTTP 256 KiB, 1 MiB y 8 MiB con `curl`, `wget` y
Python con `sha256` correcto; `ping` y `ping_group_range` funcionan;
NetworkManager muestra `lo` y `eth0` conectados. El DNS externo no se puede
verificar en el host; la ruta UDP DNS se prueba contra un servidor local en
`10.0.2.2`. La validación post-instalación está superada; `polkit.service`
falla en el perfil `core` mínimo (falta `polkitd`).

## 12. Limitaciones

- Una sola interfaz; la configuración se puede cambiar por `set_config`
  (DHCP runtime o provider rtnetlink de `kernel`), pero la pila no modela
  múltiples direcciones simultáneas ni IPv6. El DNS se publica en `NetConfig`;
  el fichero `/etc/resolv.conf` se escribe en el arranque y no en cada
  renovación DHCP.
- Sin reensamblado de fragmentos IPv4; los fragmentos se descartan.
- ICMP echo request/reply, ping/raw sockets y entrega de errores type 3/11 a
  TCP/UDP; otros tipos ICMP solo se entregan a `SOCK_RAW` (sin `SOCK_DGRAM` de
  errores).
- UDP sin checksum de salida; cola acotada con descarte del más antiguo.
- TCP activo/pasivo fiable: retransmisión de SYN/datos/FIN, RTT/RTO con backoff
  y temporizadores en `poll`, reensamblado fuera de orden, ventana de recepción
  dinámica (64 KiB, tope 65535) y `window scale` del peer (nuestro campo se
  anuncia sin escalar, shift 0), respeto de la ventana del peer, congestión
  Reno mínima (slow start/avoidance, fast retransmit a 3 dup-ACK), send queue
  de 128 KiB con `SO_SNDBUF`, `TIME_WAIT` de 60 s y keepalive. Sin SACK
  selectivo, sin SYN cookies (backlog acotado), sin PMTU y sin recuperación
  rápida avanzada; `connect` en `kernel` sigue siendo un bucle acotado con
  presupuesto temporal, no un `Pending` del scheduler.
- DHCP solo cliente (DISCOVER/OFFER/REQUEST/ACK/NAK + renew/rebind/timers);
  sin relay ni servidor.
- Sin IPv6, NAT, netfilter, DNS aplicado ni TLS (parte de userland o fuera de
  v1).
- netlink reproduce el inventario de dispositivos al bind del grupo 1 de
  `KOBJECT_UEVENT` desde `kernel`; `NETLINK_ROUTE` sirve un inventario
  loopback/provider (`lo` en ifindex 1, `127.0.0.1/8`, `::1/128`, rutas de
  loopback y vecinos; Ethernet en ifindex 2 con `ARPHRD_ETHER` y
  `RouteLink::ethernet` sin `kind`, que no emite `IFLA_INFO_KIND`) con
  peticiones GETLINK/GETADDR/GETROUTE/GETNEIGH, mutaciones NEW/SET de enlace y
  NEW/DEL de dirección/ruta/vecino, ACK/DONE y multicast de mutaciones; el
  dispatch tolera padding de ceros tras el último mensaje y un último frame no
  alineado como Linux, pero rechaza un primer mensaje malformado. El provider
  real de `kernel` deriva la configuración activa y aplica mutaciones de
  enlace (flags), dirección (config primaria + overlay), ruta (default
  gateway/subred) y vecino (caché ARP) sobre la pila viva.
  `NETLINK_GENERIC` solo responde al dump del controlador con `NLMSG_DONE`
  vacío y devuelve errores honestos; no expone familias
  nl80211/ethtool/wireguard. Las rutas multipath, `RTA_VIA`, `RTA_SRC`, el ACK
  extendido con TLVs y los rings RX/TX no están implementados; la cola
  descarta el mensaje nuevo al llenarse y no hay filtros BPF reales (el kernel
  valida y acepta `SO_ATTACH_FILTER` como no-op y el filtrado se hace en
  userspace). `SOL_NETLINK` cubre
  `NETLINK_ADD_MEMBERSHIP`/`DROP_MEMBERSHIP`/`LIST_MEMBERSHIPS` y las opciones
  booleanas `PKTINFO`, `BROADCAST_ERROR`, `NO_ENOBUFS`, `LISTEN_ALL_NSID`,
  `CAP_ACK`, `EXT_ACK` y `GET_STRICT_CHK`; una opción desconocida es
  `ENOPROTOOPT` y una cola vacía devuelve `EAGAIN` incluso en modo bloqueante
  (los clientes usan `poll`). `KOBJECT_UEVENT` está limitado a los grupos 1, 2
  y 3; Linux expone más bits de grupo pero udev/systemd solo usan esos.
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
- Limitaciones observadas en la integración: `ping` funciona con
  `SOCK_DGRAM` (usuario `x` y root) y `SOCK_RAW` (root); el DNS externo no es
  verificable en el entorno de pruebas; LUKS y btrfs quedan fuera del MVP; la identidad ya es Kavrion
  (`uname` `0.1.0-kavrion`); systemd mantiene el aviso/taint `old-kernel` por el
  número 0.1.0 (menor que 5.14), benigno.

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
