# Sockets, netdevice, loopback y netlink

Parte de la [documentación técnica](../tecnica.md) de kernel-net.

## 9. Sockets, netdevice y loopback

`Socket` es object-safe y usa `&self`: cada implementación sincroniza sus
colas. Por defecto, `bind`/`connect`/`send`/`recv` devuelven `NotSupported`,
`shutdown`/`close` devuelven `Ok(())` y las consultas devuelven `None`/`false`.
`SocketTable`:

- asigna descriptores desde `FIRST_DYNAMIC_FD = 3`;
- incrementa el siguiente descriptor y busca un hueco libre, sin reutilizar un
  fd vivo;
- capacidad por defecto 1024 (`SocketTable::default()`);
- devuelve `EMFILE` si está llena o no encuentra hueco y `EBADF` para un
  descriptor inexistente.

La pila no usa `SocketTable`; `kernel` implementa el contrato Linux con
`UdpSocket`/`TcpSocket` y `FdObject::Socket`.

`NetDevice` expone nombre, MAC, MTU, flags, `send` y `recv`; los métodos de
envío/recepción por defecto devuelven `NotSupported`. `LoopbackDevice` usa MTU
65536, MAC cero, cola `VecDeque` protegida por `SpinLock`, límite de 256 frames
y errores `ENETDOWN`, `EMSGSIZE` y `ENOBUFS`. Al bajar la interfaz se vacía la
cola; un buffer de recepción demasiado pequeño devuelve `EMSGSIZE` y no consume
el frame.

Integración real:

- `kernel/src/virtio_net.rs` implementa `NetDevice` sobre virtio-net legacy
  (`1AF4:1000`), con colas RX/TX, cabecera virtio-net de 10 bytes, MTU 1500 y
  polling.
- `kernel/src/e1000e.rs` implementa `NetDevice` sobre Intel 82574L
  (`8086:10d3/10f6/150c`), con BAR0 MMIO, rings legacy, `DmaBuffer` de 17
  frames y polling; es el fallback cuando no hay virtio-net.
- `kernel/src/net.rs` publica una única `NetStack<Nic>` (enum
  `VirtioNet`/`E1000eNet`) con `10.0.2.15/24`, gateway `10.0.2.2` y DNS
  `10.0.2.3`.
- `kernel/src/net/tcp_socket.rs` añade `UdpSocket`, `TcpSocket` y `NetSocket`
  (más `IcmpSocket` en `kernel/src/net/icmp_socket.rs` para `SOCK_DGRAM`/`SOCK_RAW`
  con `IPPROTO_ICMP`, comprobación de `ping_group_range`/`CAP_NET_RAW`,
  auto-bind de id y wake de `Pending::NetRead`):
  puerto efímero automático, peer conectado, `connect` TCP acotado y liberación
  del puerto en `Drop`.
- Las syscalls 41-53 y 55 (`socket`, `socketpair`, `bind`, `connect`,
  `listen`, `accept`/`accept4`, `sendto`, `recvfrom`, `sendmsg`/`recvmsg`,
  `shutdown`, `getsockname`, `getpeername`, `setsockopt`/`getsockopt`) usan
  `FdObject::Socket`; `kernel` cablea los handles y las wait queues. `sendmsg` y
  `recvmsg` recorren iovecs y control en todas las familias: netlink y
  `AF_UNIX` con `SO_PASSCRED` entregan `SCM_CREDENTIALS`, y las opciones de
  timestamp añaden `SCM_TIMESTAMP*`/`SCM_TIMESTAMPING*` con ABI OLD/NEW.
  `unix.rs` implementa `AF_UNIX` stream/datagram/seqpacket con
  pathname/abstract (`decode_addr` acepta `sockaddr_un` con o sin NUL final;
  sin NUL usa todos los bytes de `sun_path[..addrlen - 2]`, como Linux),
  `listen`/`accept` para stream y seqpacket, `send_to` con
  origen, `Ucred` y derechos opacos `Arc<dyn Any + Send + Sync>` por mensaje
  (`send_with_creds_rights`, `send_to_with_creds_rights`,
  `recv_with_metadata`); los streams adjuntan credenciales y derechos al primer
  byte, guardan credenciales de propietario/peer para `SO_PEERCRED` y los
  grupos suplementarios del peer (`set_owner_groups`/`set_peer_identity`/
  `peer_groups`) para `SO_PEERGROUPS`. El wrapper de `kernel` propaga los
  grupos actuales en `socket`/`bind`/`connect`/`socketpair` para stream,
  seqpacket y datagram; `SO_PEERGROUPS` devuelve `ERANGE` si el buffer es
  corto y `ENOTCONN` si no hay identidad de peer.
  `unix/seqpacket.rs` modela la conexión seqpacket como un canal de mensajes
  acotado por dirección (128 mensajes y 64 KiB, máximo 64 KiB por mensaje):
  cada `send` encola un mensaje entero y cada `recv` consume uno, truncando al
  buffer del receptor y liberando el tamaño completo; una cola llena devuelve
  `EAGAIN`/`WouldBlock`, un mensaje mayor es `EMSGSIZE` y el cierre/`shutdown`
  produce EOF o `EPIPE` tras drenar la cola. El módulo expone además
  `UnixSocket::new`/`pair`, `kind`, `nonblock`/`set_nonblock`,
  `is_connected`/`is_listening`, `peek` y `remove_registered_path` para retirar
  del registro un pathname desenlazado; `rename_registered_path` mueve la entrada al renombrar el nodo VFS (Qt `QLocalServer`). El kernel comparte referencias de los fds,
  cierra los no entregados y despierta a los waiters al escribir y cuando una
  lectura drena capacidad de stream o seqpacket (fuera de la ruta de
  finalización).
- `recv`/`read` bloquean con `Pending::NetRead`; `send`/`write` no bloquean y
  `poll`/`epoll` se despiertan con `wake_net_waiters` cuando un `poll` de la
  pila procesa una trama o cambia la disponibilidad de un stream. `kernel`
  drena la NIC desde el timer, la salida de syscall y el idle del scheduler.

## 10. netlink

`NlMsgHeader` son 16 bytes little-endian. `NetlinkMessage::parse` valida
`len >= 16` y `len <= buf.len()` y devuelve el payload. `NlAttrHeader` son 4
bytes; `aligned_len()` redondea a múltiplos de 4 con `align()`. Están
definidos los flags `nlmsg_flags` y algunos tipos (NOOP, ERROR, DONE, OVERRUN,
`RTM_*LINK`).

`sockaddr_nl` mide 12 bytes en orden de host: `nl_family` (`AF_NETLINK = 16`),
`nl_pad` ignorado, `nl_pid` y `nl_groups`. `decode_sockaddr_nl` exige longitud
>= 12 y familia `AF_NETLINK`; `encode_sockaddr_nl` emite `nl_pad = 0`.
`NetlinkSocket` existe para `NETLINK_ROUTE` (0), `NETLINK_KOBJECT_UEVENT` (15)
y `NETLINK_GENERIC` (16), en `SOCK_RAW` o `SOCK_DGRAM`. La opción
`SOL_NETLINK` admite `NETLINK_ADD_MEMBERSHIP`/`DROP_MEMBERSHIP` y las
booleanas `PKTINFO`, `BROADCAST_ERROR`, `NO_ENOBUFS`, `LISTEN_ALL_NSID`,
  `CAP_ACK`, `EXT_ACK` y `GET_STRICT_CHK` (compartidas por duplicados); una
  opción desconocida devuelve `ENOPROTOOPT`. `LIST_MEMBERSHIPS` devuelve la
  máscara de 32 bits. Con `PKTINFO`, `recvmsg` adjunta `NETLINK_PKTINFO` con
  el `source_groups` del datagrama.

### 10.1 Bind, puertos y grupos

El socket comparte estado entre duplicados y se registra en una tabla global
por `(protocolo, portid)` con `Weak`; `Drop` borra la entrada y las muertes se
podan en cada búsqueda. Un `nl_pid = 0` pide autobind con un contador no nulo
único; un pid ya usado por otro socket del mismo protocolo devuelve
`EADDRINUSE`; rebindear el mismo socket con otro pid no nulo es `EINVAL` y
`nl_pid = 0` conserva el pid ya asignado. Para `NETLINK_KOBJECT_UEVENT` se
aceptan máscaras dentro de `KOBJECT_UEVENT_GROUPS = 3`: grupo 1 kernel, grupo 2
udev y su combinación; los bits desconocidos son `EINVAL`. `ROUTE` guarda
cualquier máscara.

Semántica real de grupos, contrastada con systemd 262:

- `MONITOR_GROUP_KERNEL = 1`: el manager de `systemd-udevd` liga este grupo y
  espera `nl_pid = 0` y credenciales `0/0/0`; los uevent del kernel y el snapshot
  de inventario solo se entregan aquí (`broadcast_uevent`, `push_event`,
  `groups & 1`). El `nl_groups` de origen que ve `recvmsg` es 1.
- `MONITOR_GROUP_UDEV = 2`: lo usa el monitor libudev/`udevadm monitor --udev`
  y recibe los eventos ya procesados que el worker de udev envía por multicast.
  El kernel no entrega uevent ni snapshot a sockets que solo tengan el grupo 2;
  un socket con máscara 3 recibe uevent por el grupo 1 y multicast de usuario
  por el 2 según el emisor.
- `MONITOR_GROUP_NONE = 0`: monitor del worker de udevd; recibe por unicast del
  manager (pid destino) y responde enviando el evento procesado al grupo 2.

`NETLINK_ADD_MEMBERSHIP`/`NETLINK_DROP_MEMBERSHIP` se apoyan en
`set_membership(group, add)`: la máscara se actualiza aunque el socket no esté
ligado, `groups_mask()` la expone para `NETLINK_LIST_MEMBERSHIPS` y `bind`
explícito la sustituye por su `nl_groups` (el autobind previo conserva la
membresía). `NETLINK_KOBJECT_UEVENT` limita la máscara a los bits 1/2/3;
`ROUTE` y `GENERIC` admiten los 32 bits.

### 10.2 Cola, envío y recepción

Cada socket tiene una `VecDeque` de `Datagram { payload, source_pid,
source_groups, creds }` acotada a 64 mensajes y 64 KiB
(`MAX_QUEUED_MESSAGES`/`MAX_QUEUED_BYTES`); si se llena se descarta el nuevo,
se incrementa `overflow` y no se bloquea. `recv`/`recv_message` no bloquean:
sin datos devuelven `WouldBlock` (`EAGAIN`) y el llamador reintenta tras
`poll`. `peek_message` copia el siguiente datagrama sin consumirlo y
`peek_len` devuelve su longitud; `recvfrom`/`recvmsg` con `MSG_PEEK` (y
`MSG_TRUNC`, que reporta `datagram_len`) permiten la sonda de tamaño de
`systemd` y la lectura en dos pasos de NetworkManager.

`send_message(pid, groups, payload, creds)` es no bloqueante:

- `(0, 0)` es el destino kernel por defecto y se acepta como descarte; un
  payload vacío es `ENODATA`.
- `pid != 0` resuelve el socket ligado del mismo protocolo: si no existe o se
  cerró es `ECONNREFUSED`; si la cola destino está llena es `WouldBlock`.
- `groups != 0` entrega a todos los sockets del protocolo que compartan algún
  bit con la máscara pedida, salvo el emisor y el pid unicast si también se
  indicó; cada copia guarda `source_groups = bound_groups & groups`. Las colas
  llenas se descartan sin fallar al emisor.
- El emisor se autoliga si no lo estaba para tener `source_pid`.
- `KOBJECT_UEVENT` limita la máscara destino a `KOBJECT_UEVENT_GROUPS`.

Los uevent del kernel usan `source_pid = 0`, `source_groups = 1` y
`Ucred { pid: 0, uid: 0, gid: 0 }`. `recv_message` devuelve además
`truncated`; `recv` conserva la firma que solo devuelve bytes copiados.
`kernel` traduce el estado a `recvfrom`/`recvmsg`: `sockaddr_nl` de origen con
pid y máscara de grupo, y `SCM_CREDENTIALS` mediante `recvmsg` cuando el socket
tiene `SO_PASSCRED`. El tráfico usuario-usuario de `NETLINK_ROUTE` usa el mismo
motor.

### 10.3 `NETLINK_ROUTE`: inventario, peticiones y atributos

`send_message(0, 0, ...)` sobre un socket `NETLINK_ROUTE` despacha el datagrama
al kernel en vez de descartarlo. Se valida el primer `nlmsghdr` (`len >= 16`,
`len <= restante` y `NLMSG_ALIGN(len) <= restante`) y se admiten varios
mensajes concatenados por datagrama. Como Linux, el despacho tolera padding de
ceros tras el último mensaje y un último frame no alineado (procesa el mensaje
y termina); es necesario para las peticiones de dump de iproute2. Un primer
mensaje malformado sigue devolviendo `EINVAL` en `sendto`, mientras que un
error de payload genera `NLMSG_ERROR` con el `seq` y `pid` de la petición. Si
el primer `nlmsghdr` de la petición llega con `nlmsg_pid = 0`, el socket lo
sustituye por el pid del emisor antes del despacho, de modo que el ACK o el
error ecoado lleva el pid real. Las respuestas se encolan en el mismo socket
con origen `pid = 0`, grupo 0 y credenciales cero.

Peticiones soportadas:

- `RTM_GETLINK` con `NLM_F_DUMP`: un `RTM_NEWLINK` con `NLM_F_MULTI` por enlace
  y `NLMSG_DONE` final. Sin dump acepta `ifinfomsg` por `ifi_index` o
  `IFLA_IFNAME`; si el índice no existe responde `NLMSG_ERROR(-ENODEV)`.
- `RTM_GETADDR` con `NLM_F_DUMP`: filtra por `ifa_family`/`ifa_index` si el
  payload no está vacío, emite un `RTM_NEWADDR` por dirección y
  `NLMSG_DONE`. Sin dump acepta `ifaddrmsg` y filtra por índice/familia/prefix
  y, opcionalmente, `IFA_LOCAL`/`IFA_ADDRESS`.
- `RTM_GETROUTE` con `NLM_F_DUMP`: filtra por `rtm_family`, tabla no nula
  (`rtm_table` o `RTA_TABLE`), `rtm_protocol` no nulo y `rtm_type` no nulo;
  emite `RTM_NEWROUTE` con `NLM_F_MULTI` y `NLMSG_DONE`. Sin dump hace una
  búsqueda de prefijo más largo por `RTA_DST` (y filtros opcionales de tabla,
  `RTA_OIF` y protocolo), devuelve `RTM_NEWROUTE` con `RTM_F_CLONED` o
  `-ENETUNREACH`; sin `RTA_DST` es `-EINVAL`.
- `RTM_GETNEIGH` con `NLM_F_DUMP`: filtra por familia, índice y máscara de
  estado; emite `RTM_NEWNEIGH` con `NDA_DST`/`NDA_LLADDR`/`NDA_CACHEINFO` y
  `NLMSG_DONE`. Sin dump busca por `ndm_ifindex`/`NDA_DST` y devuelve
  `-ENOENT` si no existe.
- `RTM_NEWLINK`/`RTM_SETLINK` aceptan cambios de `IFF_UP`/`IFF_RUNNING`
  (máscara `LOOPBACK_CHANGE_MASK`) sobre `lo`, actualizan el inventario,
  difunden `RTM_NEWLINK` al grupo `RTNLGRP_LINK` y hacen ACK si `NLM_F_ACK`;
  un índice desconocido es `-ENODEV` y otros bits de cambio `-EOPNOTSUPP`.
- `RTM_NEWADDR`/`RTM_DELADDR` parsean `ifaddrmsg` más `IFA_LOCAL`/`IFA_ADDRESS`,
  `IFA_LABEL`, `IFA_BROADCAST`, actualizan el inventario por defecto y
  difunden `RTM_NEWADDR`/`RTM_DELADDR` a `RTNLGRP_IPV4_IFADDR` o
  `RTNLGRP_IPV6_IFADDR`; con un provider de solo lectura devuelven
  `-EOPNOTSUPP`.
- `RTM_NEWROUTE`/`RTM_DELROUTE` parsean `rtmsg` más `RTA_DST`, `RTA_GATEWAY`,
  `RTA_OIF`, `RTA_PRIORITY`, `RTA_PREFSRC` y `RTA_TABLE`; validan familia,
  prefijo, gateway y enlace (`-EAFNOSUPPORT`/`-EINVAL`/`-ENODEV`), rechazan
  `RTA_MULTIPATH`/`RTA_VIA`/`RTA_SRC` con `-EOPNOTSUPP`, actualizan el
  inventario, con `NLM_F_EXCL` devuelven `-EEXIST` si la clave existe y `DEL`
  inexistente es `-ESRCH`; difunden a `RTNLGRP_IPV4_ROUTE`/`RTNLGRP_IPV6_ROUTE`.
- `RTM_NEWNEIGH`/`RTM_DELNEIGH` parsean `ndmsg` más `NDA_DST`/`NDA_LLADDR`,
  validan enlace y familia y difunden a `RTNLGRP_NEIGH`; `DEL` inexistente es
  `-ENOENT`.

Cada petición no dump con `NLM_F_ACK` recibe `NLMSG_ERROR(error = 0)` con el
`nlmsghdr` de la petición ecoado (con el `nlmsg_pid` del emisor si llegó a 0);
los dumps no añaden ACK tras `NLMSG_DONE`, como Linux. Los errores de payload
responden `NLMSG_ERROR(-errno)` con `seq`/`pid`. Los atributos de enlace son
`ifi_type`, `ifi_flags`, `ifi_change`, `IFLA_IFNAME`, `IFLA_MTU`,
`IFLA_ADDRESS`, `IFLA_OPERSTATE`, `IFLA_TXQLEN`, `IFLA_IFALIAS` e
`IFLA_LINKINFO` anidado con `IFLA_INFO_KIND` solo cuando `RouteLink::kind` no
está vacío; `RouteLink::ethernet` lo deja vacío y no emite `IFLA_INFO_KIND`.
Los de dirección son `IFA_ADDRESS`, `IFA_LOCAL` (mismos bytes), `IFA_LABEL`,
`IFA_BROADCAST` solo IPv4 si existe y `IFA_CACHEINFO` de 16 bytes a cero. Las
constantes `IFLA_*`, `IFA_*`, `RTA_*`, `NDA_*`, `NUD_*`, `RTN_*`, `RTPROT_*`,
`RT_TABLE_*`, `IFF_*`, `IF_OPER_*`, `RT_SCOPE_*`, `RTNLGRP_*`, `ARPHRD_*`,
`AF_*` y `RTM_*` se exportan desde `netlink`.

`NETLINK_GENERIC` se limita al controlador: acepta sockets, bind y membresías
a través del motor compartido, y responde al dump `GENL_ID_CTRL` con
`NLMSG_DONE` vacío; `CTRL_CMD_GETFAMILY` devuelve `-ENOENT` y el resto
`-EOPNOTSUPP`. No expone ni simula familias. Esto evita que NetworkManager
falle al abrir sus dos sockets genéricos al arrancar sin simular familias que
el kernel no ofrece.

### 10.4 Inventario, provider y hotplug

El inventario vive tras un `SpinLock` global. Sin provider instalado, el estado
por defecto es `lo` (`ifindex = 1`, tipo `ARPHRD_LOOPBACK`, flags
`IFF_UP|IFF_LOOPBACK|IFF_RUNNING`, MTU 65536, `txqlen = 1000`, kind `lo`) con
`127.0.0.1/8` (scope host, broadcast `127.255.255.255`) y `::1/128` (scope
host). `clear_route_provider` retira el provider y reinicia ese inventario.

`RouteLink::ethernet(ifindex, name, address)` construye un enlace Ethernet de
laboratorio: tipo `ARPHRD_ETHER`, MTU 1500, `txqlen = 1000`, flags
`IFF_BROADCAST|IFF_MULTICAST`, `operstate` down y `kind` vacío, por lo que no
se emite `IFLA_LINKINFO`/`IFLA_INFO_KIND`. El provider real sitúa `lo` en
ifindex 1 y `eth0` en ifindex 2.

El `kernel` instala su provider con `set_route_provider(Arc<dyn RouteProvider>)`
en `kernel/src/net/route.rs` (inventario `lo` + interfaz activa y broadcast al
publicar la pila).
`RouteProvider` exige `snapshot() -> RouteSnapshot { links, addrs, routes,
neighbors }` y ofrece `set_link_flags`, `add_addr`, `del_addr`, `add_route`,
`del_route`, `add_neighbor` y `del_neighbor` con implementación por defecto
`EOPNOTSUPP` para providers de solo lectura. Un provider de solo lectura que
devuelva `EOPNOTSUPP` al cambiar flags de `lo` recibe un ACK igualmente: el
cambio se guarda como overlay de flags de loopback aplicado a los snapshots
siguientes. Tras una mutación correcta se difunde la notificación multicast
correspondiente. `route_snapshot()` devuelve el snapshot activo. Para hotplug,
el `kernel` llama a `broadcast_route_link(&RouteLink, added)`,
`broadcast_route_addr(&RouteAddr, added)`, `broadcast_route_entry(&RouteEntry,
added)` y `broadcast_route_neighbor(&RouteNeighbor, added)`: emiten
`RTM_NEW*`/`RTM_DEL*` a `RTNLGRP_LINK = 1`, `RTNLGRP_NEIGH = 3`,
`RTNLGRP_IPV4_IFADDR = 5`, `RTNLGRP_IPV4_ROUTE = 7`, `RTNLGRP_IPV6_IFADDR = 9`
o `RTNLGRP_IPV6_ROUTE = 11` según el caso. La suscripción se toma de la máscara
del socket (`bind`/`set_membership`, bit `1 << (grupo - 1)`), el origen es
`pid = 0`, `source_groups = bit del grupo` y credenciales cero; `broadcast_*`
devuelve cuántos sockets aceptaron el datagrama. Los uevent (`KOBJECT_UEVENT`)
mantienen su semántica de grupo 1.
