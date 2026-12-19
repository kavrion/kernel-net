# 8. Pila IPv4 (`NetStack<D>`)

Parte de la [documentación técnica](../tecnica.md) de kernel-net.

`NetStack<D>` se construye con `NetStack::new(Arc<D>, NetConfig)`. El buffer de
recepción se dimensiona con `D::mtu() + 14`, acotado entre `ETH_MIN_FRAME_LEN` y
`65535 + 14`.

```text
NetConfig { ip: Ipv4Addr, prefix_len: u8, gateway: Ipv4Addr, dns: Option<Ipv4Addr> }
```

## 8.1 Poll y ARP

- `poll()` incrementa el reloj interno, drena `D::recv` en bucle y procesa cada
  frame; devuelve `true` si procesó al menos uno. Un error o un buffer corto
  detiene el drenaje sin bloquear. Al terminar emite los ACK de actualización
  de ventana pendientes de conexiones TCP cuyo lector drenó datos.
- `handle_frame` descarta frames cuya MAC destino no sea la del dispositivo ni
  broadcast, y despacha por EtherType.
- `arp_resolve(ip)` rechaza `0.0.0.0` y multicast, devuelve broadcast para
  `255.255.255.255` y su propia MAC para la IP local. Un fallo de caché emite
  un ARP request broadcast y devuelve `WouldBlock`; el datagrama o SYN que
  disparó el fallo no se encola, el llamador reintenta tras `poll`.
- Las respuestas ARP actualizan la caché y se notifican con
  `take_arp_event`; las peticiones para la IP local se responden.
- `send_ipv4` valida el MTU (`EMSGSIZE`) para tráfico no local, asigna `id`
  incremental, calcula el checksum de cabecera y emite la trama con padding a
  60 bytes. Si el destino es `127.0.0.0/8` o la IP propia de la interfaz, el
  paquete se entrega localmente sin tocar la NIC (origen `dst` en loopback o
  la IP propia en otro caso); `arp_resolve`/`next_hop_mac` tratan esas
  direcciones como locales y no emiten ARP.

## 8.2 UDP

- `udp_alloc` reserva un puerto efímero entre 49152 y 65535; `udp_bind(port)`
  enlaza uno concreto y `EADDRINUSE` si ya existe; `udp_unbind` libera y
  descarta la cola.
- Cada puerto tiene una `UdpQueue` de 16 datagramas y 64 KiB. Al llenarse se
  descarta el más antiguo; un datagrama mayor que 64 KiB se ignora.
- `udp_send(src_port, dst, dst_port, data)` construye la cabecera, resuelve el
  siguiente salto (broadcast, enlace directo, IP local o gateway) y envía. Un
  ARP pendiente devuelve `WouldBlock` sin encolar los datos.
- `udp_recv(port, buf)` extrae un datagrama truncado a `buf` y devuelve
  `(origen, puerto, bytes)`. Un puerto no enlazado es `InvalidArgument`.
- `udp_readable(port)` indica si hay datagramas.

## 8.3 TCP cliente

- `tcp_alloc`/`tcp_bind`/`tcp_unbind` reservan y liberan puertos con la misma
  tabla que el resto de la pila (mapa separado de UDP).
- `tcp_connect(dst_ip, dst_port)` resuelve el siguiente salto, reserva puerto,
  envía `SYN` con una ISN incremental (paso `0x0001_0001`) y ventana máxima
  `TCP_WINDOW = 65535` (el hueco real de la cola RX, sin window scaling). Si el
  ARP falla devuelve `WouldBlock` sin reservar el puerto.
- `tcp_connect_bound(port, dst, dport)` hace la apertura activa sobre un puerto
  ya reservado; un socket ya conectado devuelve `EISCONN`.
- `tcp_send(port, data)` exige `Established`, envía `PSH|ACK` con el checksum
  correcto y acepta como mucho `min(peer_mss, mtu - 40, TCP_MAX_MSS)` bytes
  (un MSS por llamada). No hay cola de retransmisión: si el ARP del peer falla,
  devuelve `WouldBlock` antes de avanzar `snd_nxt`.
- `tcp_peek` copia bytes en orden sin consumirlos (`MSG_PEEK` de TCP).
- `tcp_recv` extrae bytes en orden de una cola de 64 KiB; `tcp_eof` indica FIN
  o RST; `tcp_readable` combina datos y EOF; `tcp_writable` exige
  `Established`. Al drenar, si el hueco libre supera la última ventana
  anunciada, marca la conexión para emitir un ACK de actualización en el
  siguiente `poll()` (nunca desde el completion con `PROCESSES` tomado).
- `tcp_close` envía `FIN|ACK` desde `Established`/`CloseWait`; no hay timers,
  así que la entrada permanece en `FinWait1`/`LastAck` hasta que el llamador
  libere el puerto con `tcp_unbind`.
- En recepción, un `RST` cierra y marca EOF. Los datos en orden se encolan
  solo hasta el hueco libre de la cola; `rcv_nxt` avanza únicamente por los
  bytes aceptados y cada ACK anuncia el hueco restante (hasta `TCP_WINDOW`).
  Los bytes que no caben no se confirman ni se descartan en silencio: el peer
  los reenviará cuando el lector libere espacio y el ACK de actualización
  reabra la ventana. Un segmento solapado se recorta; uno futuro o duplicado se
  reconoce con el `rcv_nxt` actual para pedir retransmisión, pero no se
  reensambla. Los datos en `FinWait1`/`FinWait2` también se encolan (half-close
  local). El SYN con ACK valida `ack == snd_nxt` y extrae el MSS del peer (536
  si no hay opción). Los checksums inválidos se descartan.

Constantes relevantes:

| Constante | Valor | Uso |
|---|---:|---|
| `EPHEMERAL_PORT_START`/`END` | 49152/65535 | puertos efímeros UDP/TCP |
| `UDP_RX_QUEUE_LEN` | 16 | datagramas por socket UDP |
| `UDP_RX_QUEUE_BYTES` | 64 KiB | bytes por socket UDP |
| `TCP_RX_QUEUE_BYTES` | 64 KiB | bytes por conexión TCP |
| `TCP_WINDOW` | 65535 | ventana máxima anunciada (= hueco de cola, tope `u16`) |
| `TCP_DEFAULT_MSS` | 536 | MSS sin opción del peer |
| `TCP_MAX_MSS` | 1460 | tope de payload TCP |
| `TCP_DEFAULT_BACKLOG` | 8 | backlog de `tcp_listen` |
| `TCP_MAX_BACKLOG` | 64 | tope de las colas de un listener |
| `ICMP_RX_QUEUE_LEN` | 16 | mensajes por socket ICMP |
| `ICMP_RX_QUEUE_BYTES` | 64 KiB | bytes por socket ICMP |

## 8.4 TCP servidor (`listen`/`accept`)

- `tcp_listen(port)` y `tcp_listen_with_backlog(port, backlog)` reservan un
  listener; un puerto 0, `backlog = 0`, un socket cliente ya enlazado o un
  listener existente devuelven `InvalidArgument`/`EADDRINUSE`. `backlog` se
  recorta a `TCP_MAX_BACKLOG` y acota por separado la cola de `SYN_RECEIVED` y
  la de conexiones completadas.
- Un `SYN` sin `ACK` crea una entrada pendiente, elige una ISN incremental y
  responde `SYN|ACK` con la ventana disponible (hueco de cola) y opción MSS
  igual al MSS de recepción (`mtu - 40`, máximo 1460). Un `SYN` retransmitido
  reenvía el mismo `SYN|ACK` sin duplicar la entrada.
- El tercer `ACK` debe cumplir `ack == snd_nxt` y `seq == rcv_nxt`. Al
  completarse, se reserva un handle efímero (sin colisionar con
  `tcp_sockets` ni con listeners), la conexión se inserta en la tabla con
  `local_port = puerto de escucha` y se encola para `tcp_accept`.
- `tcp_accept(port)` devuelve `Option<TcpAccepted>` con `handle`, `remote_ip` y
  `remote_port`; `None` si no hay handshakes completos y `InvalidArgument` si
  el puerto no es un listener. Los pendientes a medias no se aceptan.
- Los segmentos posteriores se demultiplexan por `(puerto de escucha, IP
  remota, puerto remoto)` hacia el handle correspondiente y reutilizan la
  misma lógica de datos/FIN/RST que el cliente. Los `ACK` de salida usan el
  puerto de escucha como origen; `tcp_send`, `tcp_recv`, `tcp_close` y las
  consultas de readiness operan sobre el handle.
- Al llenarse el backlog se rechaza un `SYN` con `RST|ACK`; un segmento
  extraño dirigido al listener recibe `RST` (o `RST|ACK` si no traía `ACK`),
  mientras que un `RST` suelto se ignora. Un `RST` sobre una conexión hija la
  cierra, marca EOF, la saca de la cola de aceptación y libera el mapeo por
  4-tupla para permitir un handshake nuevo desde el mismo cliente; el handle
  antiguo sigue existiendo hasta `tcp_unbind`.
- `tcp_unlisten(port)` elimina el listener, sus pendientes y todas sus
  conexiones hijas. `tcp_unbind(handle)` libera una conexión aceptada (y su
  entrada en las colas del listener); `tcp_unbind` sobre un puerto de escucha
  equivale a `tcp_unlisten`. No hay timers, SYN cookies ni `TIME_WAIT`
  temporizado.

## 8.5 Cliente DHCP

`dhcp` es un módulo puro, sin sockets ni temporizadores:

- `DhcpHeader` son 236 bytes (`op`, `htype`, `hlen`, `xid`, direcciones,
  `chaddr[16]`, ...); `DhcpMessage::parse` exige 240 bytes mínimos, valida el
  magic cookie `99.130.83.99` y parsea las opciones.
- Opciones soportadas: tipo de mensaje (53), server id (54), IP pedida (50),
  máscara (1), router (3), DNS (6) y lease time (51). Las longitudes conocidas
  se validan de forma estricta; las desconocidas se saltan. `PAD` (0) se
  ignora y `END` (255) termina; un flujo que acaba justo en un límite sin
  `END` se acepta. Un tipo de mensaje desconocido deja `message_type = None`.
- Solo se conserva el primer router y el primer DNS de listas con varias
  direcciones. `DhcpMessage::encode` produce cabecera + cookie + opciones +
  `END`; `write_to` rechaza buffers cortos.
- `DhcpClient` implementa `Init -> Selecting -> Requesting -> Bound`:
  `start(xid)` emite DISCOVER, `on_packet` valida `BOOTREPLY`, Ethernet
  (`htype=1`, `hlen=6`), `xid` y `chaddr`, acepta OFFER (con `yiaddr` y server
  id) y pasa a `Requesting`; `request()` emite REQUEST con la IP pedida y el
  server id; ACK crea `DhcpLease` (`ip`, máscara, router, DNS, lease, server
  id) y pasa a `Bound`; NAK vuelve a `Init`. Paquetes de otra transacción o
  estado devuelven `Ignored`; un payload malformado devuelve error.
- Sin renovación/rebinding, sin relay ni servidor DHCP, y sin aplicar la lease
  a `NetConfig`: eso queda para `kernel` (arranque y timers).

## 8.6 Sockets ICMP (ping y raw)

- `icmp_open(kind)` reserva un handle en una tabla `BTreeMap<u32,
  IcmpSocketState>`; `icmp_close` lo libera. `IcmpKind::Datagram` corresponde a
  `SOCK_DGRAM` ping y `IcmpKind::Raw` a `SOCK_RAW`.
- `icmp_bind(handle, ip, id)` acepta `0.0.0.0`, la IP activa o loopback; un
  segundo bind es `InvalidArgument`. Los ping sockets eligen un id efímero
  (49152..=65535) si `id == 0`, rechazan ids duplicados con `EADDRINUSE` y
  devuelven el id elegido; los raw ignoran el puerto y devuelven 0.
- `icmp_send` para `Datagram` exige al menos 8 bytes, sustituye el id por el
  del socket y recalcula el checksum (`prepare_ping_message`); para `Raw` envía
  el payload tal cual. Reutiliza `next_hop_mac`/`send_ipv4` (ARP, MTU,
  loopback). Un ARP pendiente devuelve `WouldBlock`.
- `icmp_recv(handle, buf)` devuelve `(origen, copiado, longitud_original)`; los
  raw reciben la cabecera IPv4 completa y los ping sockets solo el mensaje
  ICMP. Las colas son acotadas y descartan el mensaje más antiguo al llenarse.
- En recepción, `handle_icmp` valida checksum, entrega copia a todos los raw
  cuyo bind coincida, entrega echo reply al ping socket con el mismo id y
  responde a echo request por `send_ipv4`.
- `icmp_readable(handle)` expone la presence de mensajes para `poll`.
