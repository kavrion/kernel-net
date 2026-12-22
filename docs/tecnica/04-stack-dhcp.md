# 8. Pila IPv4 (`NetStack<D>`)

Parte de la [documentación técnica](../tecnica.md) de kernel-net.

`NetStack<D>` se construye con `NetStack::new(Arc<D>, NetConfig)`. El buffer de
recepción se dimensiona con `D::mtu() + 14`, acotado entre `ETH_MIN_FRAME_LEN` y
`65535 + 14`.

```text
NetConfig { ip: Ipv4Addr, prefix_len: u8, gateway: Ipv4Addr, dns: Option<Ipv4Addr> }
```

## 8.1 Poll, reloj y ARP

- `poll()` lee el reloj monotónico del kernel en milisegundos (o avanza 1 ms
  por llamada en tests host sin reloj), drena `D::recv` en bucle y procesa cada
  frame; devuelve `true` si procesó un frame o si un temporizador (ARP, TCP,
  `TIME_WAIT`, keepalive) transmitió o cambió estado. `poll_at(now_ms)`,
  `advance_time_ms(ms)` y `set_time_ms(ms)` permiten reloj manual determinista
  en tests. Al terminar emite ACKs de actualización de ventana pendientes y
  ejecuta temporizadores TCP.
- `handle_frame` descarta frames cuya MAC destino no sea la del dispositivo ni
  broadcast, y despacha por EtherType.
- `arp_resolve(ip)` rechaza `0.0.0.0` y multicast, devuelve broadcast para
  `255.255.255.255` y su propia MAC para la IP local. Un fallo de caché emite
  un ARP request broadcast y devuelve `WouldBlock`; las peticiones pendientes se
  reintentan cada 1 s como máximo 5 veces y la caché expira a los 300 s reales.
  Las respuestas ARP actualizan la caché y se notifican con `take_arp_event`;
  las peticiones para la IP local se responden. `arp_insert`/`arp_remove`
  permiten mutaciones rtnetlink de vecinos.
- `send_ipv4` valida el MTU (`EMSGSIZE`) para tráfico no local, asigna `id`
  incremental, calcula el checksum de cabecera, aplica el TOS y emite la trama
  con padding a 60 bytes. Si el destino es `127.0.0.0/8` o la IP propia de la
  interfaz, el paquete se entrega localmente sin tocar la NIC; `arp_resolve`/
  `next_hop_mac` tratan esas direcciones como locales y no emiten ARP.
- `set_config` sustituye la configuración activa (IP/máscara/gateway/DNS) e
  invalida la caché ARP si cambia la topología; `set_link_up` modela
  `IFF_UP` y hace que las transmisiones no locales devuelvan `ENETDOWN`.
  `stats()` expone contadores (`rx_frames`, `tx_frames`, `arp_requests`,
  `arp_replies`, `icmp_errors`) y `udp_ports()`/`tcp_connections()` sirven de
  base para un futuro `/proc/net`.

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
- `tcp_connect(dst_ip, dst_port)` resuelve el siguiente salto, reserva puerto y
  envía un `SYN` con ISN incremental (`0x0001_0001`), opciones `MSS` y
  `WS(0)` (nuestro campo de ventana no se escala) y ventana anunciada máxima
  `TCP_WINDOW`. El `SYN` queda en la cola de retransmisión; un RTO inicial de
  1 s con backoff exponencial (mínimo 200 ms, máximo 60 s) lo reenvía hasta 6
  veces y luego cierra con `ETIMEDOUT`. Un `RST|ACK` válido cierra con
  `ECONNREFUSED`. `tcp_connect_bound(port, dst, dport)` hace la apertura activa
  sobre un puerto reservado. Un fallo de ARP devuelve `WouldBlock`.
- `tcp_send(port, data)` encola hasta el hueco de la cola de envío (128 KiB por
  defecto o `SO_SNDBUF`) en segmentos de `min(peer_mss, mtu - 40, 1460)` bytes,
  marca los enviados y los transmite inmediatamente hasta agotar
  `min(ventana_del_peer, cwnd)`. La ventana del peer se toma del campo
  `window` de cada ACK y se multiplica por el `window scale` que anunció el
  peer en su SYN|ACK; el `cwnd` inicial es 4 MSS, crece en slow start/avoidance
  al confirmar bytes, se divide a la mitad en pérdida (timeout o 3 ACKs
  duplicados con retransmisión rápida) y cada ACK puede abrir el envío de datos
  pendientes. Un ACK parcial recorta el segmento. Un ARP sin resolver devuelve
  `WouldBlock` antes de aceptar datos.
- Temporizadores y RTO se ejecutan en `poll`: RTT estimado con muestreo de
  Karn (`srtt`/`rttvar`), backoff exponencial; hasta 8 retransmisiones de datos
  y 5 de FIN antes de `ETIMEDOUT`. Los datos/ACKs se retransmiten desde la cola
  de envío sin avanzar `snd_nxt`. Keepalive opcional (`SO_KEEPALIVE`/
  `TCP_KEEP*`) envía sondas ACK con `seq = snd_una - 1` y cierra por timeout.
- Recepción: cola ordenada de 64 KiB con hueco anunciado dinámico; los
  segmentos fuera de orden dentro de la ventana se guardan (reservando hueco) y
  se reensamblan al llegar el hueco; duplicados/solapados se recortan. El
  `FIN` se consume en orden (también si llega fuera de orden) y transita la
  máquina de estados. `tcp_peek` copia sin consumir (`MSG_PEEK`). Al drenar, si
  la ventana supera la última anunciada se marca un ACK de actualización que
  `poll` emite. Los segmentos con checksum inválido se descartan.
- `tcp_recv`/`tcp_readable`/`tcp_eof`/`tcp_writable`/`tcp_state` conservan su
  firma; `tcp_take_error`/`tcp_error` exponen `SO_ERROR` y `RST`, timeout de
  retransmisión/keepalive e ICMP unreachable (type 3/11) se mapean a
  `ECONNREFUSED`/`EHOSTUNREACH`/`ENETUNREACH`/`EMSGSIZE`/`ETIMEDOUT`.
  `tcp_set_tos`, `tcp_set_send_buffer`, `tcp_set_recv_buffer` y
  `tcp_set_keepalive` aplican opciones de socket.
- Cierre activo: `tcp_close` encola `FIN|ACK` tras los datos pendientes y pasa
  a `FinWait1`/`LastAck`; el `FIN` se retransmite con RTO. `FinWait2 -> TimeWait`
  al recibir el FIN del peer, con ACK ante FIN duplicado y expiración de
  `TIME_WAIT` a los 60 s (constante `TCP_TIME_WAIT_MS`).

## 8.4 TCP servidor (`listen`/`accept`)

- `tcp_listen(port)` y `tcp_listen_with_backlog(port, backlog)` reservan un
  listener; un puerto 0, `backlog = 0`, un socket cliente ya enlazado o un
  listener existente devuelven `InvalidArgument`/`EADDRINUSE`. `backlog` se
  recorta a `TCP_MAX_BACKLOG` y acota por separado la cola de `SYN_RECEIVED` y
  la de conexiones completadas.
- Un `SYN` sin `ACK` crea una entrada `SYN_RECV` con ISN incremental y responde
  `SYN|ACK` con ventana dinámica, opción `MSS` (`mtu - 40`, máximo 1460) y
  `WS(0)` solo si el cliente ofreció window scale. Un `SYN` retransmitido
  reenvía el mismo `SYN|ACK` sin duplicar la entrada; el temporizador de poll
  retransmite `SYN|ACK` con RTO y descarta pendientes agotados.
- El tercer `ACK` debe cumplir `ack == snd_nxt` y `seq == rcv_nxt`; al
  completarse se reserva un handle efímero, se fija la ventana del peer y el
  `cwnd`, se inserta en la tabla con `local_port = puerto de escucha` y se
  encola para `tcp_accept`. Los pendientes a medias no se aceptan.
- Los segmentos posteriores se demultiplexan por `(puerto de escucha, IP
  remota, puerto remoto)` hacia el handle correspondiente y reutilizan toda la
  lógica de datos/FIN/RST/ACK/retransmisión/OOO del cliente. Un `RST` sobre una
  conexión hija la cierra, marca EOF/error, la saca de la cola de aceptación y
  libera el mapeo por 4-tupla para permitir un handshake nuevo desde el mismo
  cliente; el handle antiguo sigue existiendo hasta `tcp_unbind`.
- Al llenarse el backlog se rechaza un `SYN` con `RST|ACK`; un segmento
  extraño dirigido al listener recibe `RST` (o `RST|ACK` si no traía `ACK`),
  mientras que un `RST` suelto se ignora. `tcp_unlisten(port)` elimina el
  listener, sus pendientes y todas sus conexiones hijas. `tcp_unbind(handle)`
  libera una conexión aceptada (y su entrada en las colas del listener);
  `tcp_unbind` sobre un puerto de escucha equivale a `tcp_unlisten`.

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
- `DhcpClient` implementa `Init -> Selecting -> Requesting -> Bound` además de
  `Renewing` y `Rebinding`: `start(xid)` emite DISCOVER, `on_packet` valida
  `BOOTREPLY`, Ethernet (`htype=1`, `hlen=6`), `xid` y `chaddr`, acepta OFFER
  (con `yiaddr` y server id) y pasa a `Requesting`; `request()` emite REQUEST
  con la IP pedida y el server id; ACK crea `DhcpLease` (`ip`, máscara, router,
  DNS, lease, server id), guarda T1/T2 opcionales (opciones 58/59) y pasa a
  `Bound`; NAK vuelve a `Init`. Paquetes de otra transacción o estado devuelven
  `Ignored`; un payload malformado devuelve error.
- `renew(xid)` (desde `Bound`) construye un REQUEST unicast con `ciaddr` y
  `flags=0` sin server-id/IP pedida y pasa a `Renewing`; `rebind(xid)` emite el
  REQUEST con broadcast desde `Bound`/`Renewing` y pasa a `Rebinding`. Un ACK
  en `Renewing`/`Rebinding` fusiona la lease (conserva los campos omitidos) y
  vuelve a `Bound`; un NAK reinicia a `Init`. `timers()` deriva
  `t1/t2/lease_secs` de las opciones 58/59 o de 50 %/87,5 % del lease.
- `kernel` instala el cliente ligado en `net::dhcp_runtime`: sondea T1
  (renovación unicast al server-id), T2 (rebind broadcast), expiry (nuevo
  DISCOVER) y reintentos cada 2 s; cada ACK nuevo aplica IP/máscara/gateway/DNS
  a `NetStack` (`set_config`) y al snapshot de arranque. Sin relay ni servidor
  DHCP; el fichero `/etc/resolv.conf` se sigue escribiendo en el arranque.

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
- Los ICMP de error (destination unreachable type 3 y time exceeded type 11)
  extraen la cabecera IPv4 citada y los primeros 8 bytes de transporte:
  `handle_icmp_error` cierra la conexión TCP coincidente con el error mapeado
  (`ECONNREFUSED`/`EHOSTUNREACH`/`ENETUNREACH`/`EMSGSIZE`) y guarda el error en
  el socket UDP correspondiente (`udp_take_error`). `stats().icmp_errors`
  cuenta los errores procesados.
- `icmp_readable(handle)` expone la presence de mensajes para `poll`.

## 8.7 Diagnóstico y estado

`NetStack` expone `config()`, `set_config()`, `link_up()`/`set_link_up()`,
`arp_cache()`, `arp_insert()`/`arp_remove()`, `stats()`, `udp_ports()` y
`tcp_connections()` (estructura `TcpConnectionInfo` con puertos, estado,
secuencias, ventana del peer, MSS, bytes en cola y retransmisiones). En
`kernel`, `net::snapshot()` agrega configuración activa, interfaz/MAC/MTU,
estado de enlace, contadores, vecinos ARP, puertos UDP y conexiones TCP como
base de un futuro `/proc/net`.
