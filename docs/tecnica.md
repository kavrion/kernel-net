# kernel-net — documentación técnica

**Versión:** 0.3 · **Estado:** pila IPv4 mínima con ARP, ICMP echo, UDP y TCP
cliente; 83 tests de host (49 unitarios y 34 de integración).

## 1. Arquitectura

La capa de red se divide en dos niveles: los módulos de formato y la pila que
los conecta sobre un `NetDevice`.

```text
kernel (syscall/fd/process)
  └── kernel::net        pila global, UdpSocket/TcpSocket, Pending::NetRead
        └── NetStack<VirtioNet>
              ├── IPv4 + ICMP echo + UDP + TCP cliente
              ├── ARP + Ethernet
              └── NetDevice  (kernel/src/virtio_net.rs, loopback en este crate)

módulos independientes: addr, checksum, ethernet, arp, ipv4, udp, tcp,
socket (SocketTable), netdev, loopback, netlink
```

`NetStack<D>` es el pipeline real: recibe frames de `D::recv` en `poll`, los
clasifica por Ethernet/IPv4 y los entrega a ICMP, UDP o TCP; en transmisión
construye ARP/IPv4/UDP/TCP y llama a `D::send`. No conoce procesos, scheduler
ni syscalls: el bloqueo y la traducción a `poll` viven en `kernel`.

`SocketTable` no participa en `NetStack`: sigue siendo una tabla de descriptores
independiente para experimentos y tests. La integración con descriptores Linux
la hace `kernel::net` con sus propios puertos UDP/TCP y `FdObject::Socket`.

## 2. Módulos

| Módulo | Contenido |
|---|---|
| `addr` | `Ipv4Addr`, `MacAddr`, parseo estricto, `Display` y clasificación |
| `checksum` | Checksum de Internet RFC 1071 |
| `ethernet` | Cabecera Ethernet II de 14 bytes y EtherTypes |
| `arp` | Paquete ARP Ethernet/IPv4 y caché con expiración |
| `ipv4` | Cabecera IPv4, longitudes, checksum y detección de fragmentos |
| `udp` | Cabecera UDP de 8 bytes |
| `tcp` | Cabecera TCP, estados y eventos |
| `stack` | Pila IPv4/ARP/ICMP/UDP/TCP sobre `NetDevice` |
| `stack/tcp` | Estado por puerto, demultiplexado, handshake y checksum TCP |
| `socket` | Trait `Socket`, direcciones y tabla de descriptores |
| `netdev` | Trait `NetDevice` y flags `IFF_*` |
| `loopback` | Interfaz `lo` en memoria |
| `netlink` | `nlmsghdr`, `nlattr` y alineación |

`lib.rs` solo declara módulos y reexporta la API pública; no contiene lógica.

## 3. Direcciones

`Ipv4Addr` es `repr(transparent)` sobre `[u8; 4]` en orden de red.
`parse` acepta exactamente cuatro componentes decimales de 1 a 3 dígitos y rango
0..=255; `"1.2.3"`, `"1.2.3.4.5"`, `"256.1.1.1"` y caracteres no numéricos se
rechazan con `InvalidArgument`. `to_u32`/`from_u32` usan big-endian.

`MacAddr` es `repr(transparent)` sobre `[u8; 6]`. `parse` exige exactamente
`xx:xx:xx:xx:xx:xx` o `xx-xx-...` con separador consistente y hexadecimal de
dos dígitos. `Display` siempre usa minúsculas y `:`. `is_unicast` mira el bit
menos significativo del primer octeto e `is_local` el bit U/L.

## 4. Checksum

`internet_checksum` suma palabras de 16 bits en big-endian, pliega acarreos y
devuelve el complemento a uno. `verify_checksum` comprueba que el resultado
sobre datos que ya incluyen el campo checksum sea 0. Las longitudes impares se
rellenan con un byte cero. Vector de referencia: cabecera IPv4
`4500 0073 ...` sin checksum produce `0xb861`.

`carry_fold` pliega un acumulador de 32 bits. Se reutiliza en las sumas con
pseudo-cabecera de UDP (validación) y TCP (envío y recepción).

## 5. Ethernet y ARP

`EthernetHeader` son 14 bytes: MAC destino, MAC origen y EtherType big-endian.
`parse` devuelve cabecera y payload; `build` escribe cabecera + payload y no
añade el padding a 60 bytes (lo hace la pila/driver). Los buffers cortos
devuelven `InvalidArgument`.

`ArpPacket` son 28 bytes con `htype=1`, `ptype=0x0800`, `hlen=6` y `plen=4`;
`parse` rechaza combinaciones distintas con `Corrupted` y operaciones
desconocidas con `NotSupported`.

`ArpCache` es un `Vec` acotado:

- `insert(ip, mac, now)` purga primero las entradas expiradas, refresca una
  entrada existente o añade una nueva;
- si está llena, desaloja la entrada de `updated_at` más antiguo;
- `lookup(ip, now)` purga primero las entradas con edad `>= timeout_ticks`;
- `remove`, `expire`, `len`, `entries` para diagnóstico.

Los ticks son abstractos; `NetStack` los incrementa en cada `poll`. Capacidad
por defecto 64 y timeout 300 ticks. La pila solo inserta entradas al procesar
ARP request/reply; no genera tráfico ARP salvo al resolver un siguiente salto.

## 6. IPv4 e ICMP

Cabecera `repr(C)` de 20 bytes. `parse` valida:

1. longitud mínima 20;
2. versión 4;
3. IHL entre 5 y 15;
4. `header_len <= buf.len()`;
5. `total_len >= header_len` y `total_len <= buf.len()`.

El payload devuelto se recorta a `total_len`, ignorando padding Ethernet. La
validación del checksum es independiente (`verify_header_checksum`) para no
rechazar capturas con offload. `is_fragment` mira MF y el offset, ignorando DF;
la pila descarta los fragmentos y no hay reensamblado.

`write_to` zeroa los bytes de opciones si `ihl > 5` y no las interpreta.
`compute_checksum` serializa la cabecera, pone el checksum a cero y aplica RFC
1071.

ICMP se limita a echo reply: la pila acepta un echo request (`type 8`, `code
0`), valida el checksum, reescribe el tipo a 0 y devuelve el mismo payload al
origen. Los demás tipos y los mensajes de error se ignoran. `IPPROTO_ICMP` es
la constante de despacho; no hay API pública de ICMP.

## 7. UDP y TCP

`UdpHeader` son 8 bytes. `parse` exige `len >= 8` y `len <= buf.len()`, y
devuelve el payload recortado a `len`. `UdpHeader::new` rechaza longitudes que
no caben en `u16`. La pila valida el checksum UDP con pseudo-cabecera cuando el
campo no es cero; en envío lo deja a cero, permitido en IPv4.

`TcpHeader` son 20 bytes mínimos; el offset de datos sale del nibble alto de
`data_offset_flags` (bytes 12-13). `parse` acepta offsets de 20 a 60 bytes y
rechaza el resto con `Corrupted`; el payload empieza en `data_offset`. Las
opciones no se interpretan salvo `MSS` en el SYN|ACK; `write_to` zeroa sus
bytes. El checksum TCP siempre se calcula y se valida con la pseudo-cabecera
IPv4 (`tcp_checksum`).

La máquina de estados cubre:

- apertura activa (`Closed -> SynSent -> Established`);
- apertura pasiva (`Closed -> Listen -> SynRecv -> Established`);
- cierre activo (`FinWait1 -> FinWait2 -> TimeWait`, y `TimeWait -> Closed` por
  timeout);
- cierre pasivo (`CloseWait -> LastAck -> Closed`);
- cierre simultáneo (`Closing -> TimeWait`);
- `Rst` cierra desde cualquier estado;
- timeouts desde `SynSent`, `SynRecv`, `FinWait1`, `FinWait2` y `TimeWait`.

La pila solo usa la apertura activa y el cierre activo/pasivo. `TcpConnection`
solo guarda el estado actual; los números de secuencia, el MSS del peer y la
cola de recepción viven en `stack/tcp.rs`. Cualquier pareja estado/evento no
contemplada devuelve `KernelError::Abi(EPROTO)`.

## 8. Pila IPv4 (`NetStack<D>`)

`NetStack<D>` se construye con `NetStack::new(Arc<D>, NetConfig)`. El buffer de
recepción se dimensiona con `D::mtu() + 14`, acotado entre `ETH_MIN_FRAME_LEN` y
`65535 + 14`.

```text
NetConfig { ip: Ipv4Addr, prefix_len: u8, gateway: Ipv4Addr, dns: Option<Ipv4Addr> }
```

### 8.1 Poll y ARP

- `poll()` incrementa el reloj interno, drena `D::recv` en bucle y procesa cada
  frame; devuelve `true` si procesó al menos uno. Un error o un buffer corto
  detiene el drenaje sin bloquear.
- `handle_frame` descarta frames cuya MAC destino no sea la del dispositivo ni
  broadcast, y despacha por EtherType.
- `arp_resolve(ip)` rechaza `0.0.0.0` y multicast, devuelve broadcast para
  `255.255.255.255` y su propia MAC para la IP local. Un fallo de caché emite
  un ARP request broadcast y devuelve `WouldBlock`; el datagrama o SYN que
  disparó el fallo no se encola, el llamador reintenta tras `poll`.
- Las respuestas ARP actualizan la caché y se notifican con
  `take_arp_event`; las peticiones para la IP local se responden.
- `send_ipv4` valida el MTU (`EMSGSIZE`), asigna `id` incremental, calcula el
  checksum de cabecera y emite la trama con padding a 60 bytes.

### 8.2 UDP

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

### 8.3 TCP cliente

- `tcp_alloc`/`tcp_bind`/`tcp_unbind` reservan y liberan puertos con la misma
  tabla que el resto de la pila (mapa separado de UDP).
- `tcp_connect(dst_ip, dst_port)` resuelve el siguiente salto, reserva puerto,
  envía `SYN` con una ISN incremental (paso `0x0001_0001`) y ventana fija
  `TCP_WINDOW = 65535`. Si el ARP falla devuelve `WouldBlock` sin reservar el
  puerto.
- `tcp_connect_bound(port, dst, dport)` hace la apertura activa sobre un puerto
  ya reservado; un socket ya conectado devuelve `EISCONN`.
- `tcp_send(port, data)` exige `Established`, envía `PSH|ACK` con el checksum
  correcto y acepta como mucho `min(peer_mss, mtu - 40, TCP_MAX_MSS)` bytes
  (un MSS por llamada). No hay cola de retransmisión: si el ARP del peer falla,
  devuelve `WouldBlock` antes de avanzar `snd_nxt`.
- `tcp_recv` extrae bytes en orden de una cola de 64 KiB; `tcp_eof` indica FIN
  o RST; `tcp_readable` combina datos y EOF; `tcp_writable` exige
  `Established`.
- `tcp_close` envía `FIN|ACK` desde `Established`/`CloseWait`; no hay timers,
  así que la entrada permanece en `FinWait1`/`LastAck` hasta que el llamador
  libere el puerto con `tcp_unbind`.
- En recepción, un `RST` cierra y marca EOF. Los datos en orden se encolan; un
  segmento solapado se recorta; un segmento futuro o duplicado se reconoce con
  el `rcv_nxt` actual para pedir retransmisión, pero no se reensambla. El SYN
  con ACK valida `ack == snd_nxt` y extrae el MSS del peer (536 si no hay
  opción). Los checksums inválidos se descartan.

Constantes relevantes:

| Constante | Valor | Uso |
|---|---:|---|
| `EPHEMERAL_PORT_START`/`END` | 49152/65535 | puertos efímeros UDP/TCP |
| `UDP_RX_QUEUE_LEN` | 16 | datagramas por socket UDP |
| `UDP_RX_QUEUE_BYTES` | 64 KiB | bytes por socket UDP |
| `TCP_RX_QUEUE_BYTES` | 64 KiB | bytes por conexión TCP |
| `TCP_WINDOW` | 65535 | ventana anunciada fija |
| `TCP_DEFAULT_MSS` | 536 | MSS sin opción del peer |
| `TCP_MAX_MSS` | 1460 | tope de payload TCP |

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
- `kernel/src/net.rs` publica una única `NetStack<VirtioNet>` con
  `10.0.2.15/24`, gateway `10.0.2.2` y DNS `10.0.2.3`.
- `kernel/src/net/tcp_socket.rs` añade `UdpSocket`, `TcpSocket` y `NetSocket`:
  puerto efímero automático, peer conectado, `connect` TCP acotado y liberación
  del puerto en `Drop`.
- Las syscalls 41-53 (`socket`, `bind`, `connect`, `sendto`, `recvfrom`,
  `shutdown`, `getsockname`, `getpeername`) usan `FdObject::Socket`; `accept`,
  `listen`, `sendmsg`, `recvmsg` y `socketpair` devuelven `EOPNOTSUPP`.
- `recv`/`read` bloquean con `Pending::NetRead`; `send`/`write` no bloquean y
  `poll`/`epoll` se despiertan con `wake_net_waiters` cuando un `poll` de la
  pila procesa una trama. `kernel` drena la NIC desde el timer, la salida de
  syscall y el idle del scheduler.

## 10. netlink

`NlMsgHeader` son 16 bytes little-endian. `NetlinkMessage::parse` valida
`len >= 16` y `len <= buf.len()` y devuelve el payload. `NlAttrHeader` son 4
bytes; `aligned_len()` redondea a múltiplos de 4 con `align()`.

Están definidos los flags `nlmsg_flags` y algunos tipos (NOOP, ERROR, DONE,
OVERRUN, `RTM_*LINK`), pero no hay familias ni atributos concretos
implementados ni registro de netlink en el kernel.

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
| `socket` | 3 | alta/baja de descriptores, `EMFILE`, `EBADF` |
| `netdev` | 1 | flags y valores Linux |
| `loopback` | 5 | MTU, roundtrip, cola, down, límite |
| `netlink` | 5 | longitudes, alineación, atributos |
| `tests/stack.rs` | 16 | ARP, ICMP, UDP, puertos, colas y acceso a la pila |
| `tests/stack_ipv4.rs` | 7 | IPv4, checksum, broadcast/gateway y descarte |
| `tests/tcp_stack.rs` | 11 | handshake, datos, MSS, FIN/RST, checksum y límites |
| **Total** | **83** | 49 unitarios + 34 de integración |

Los unitarios viven en `#[cfg(test)] mod tests` dentro de cada módulo. Los de
integración usan `tests/support/mod.rs` como `NetDevice` fake y no requieren
hardware ni red real.

## 12. Limitaciones

- Una sola interfaz y configuración estática; sin rutas ni DHCP/DNS resuelto.
- Sin reensamblado de fragmentos IPv4; los fragmentos se descartan.
- ICMP solo echo reply; sin errores ICMP.
- UDP sin checksum de salida; cola acotada con descarte del más antiguo.
- TCP solo cliente: sin `listen`/`accept`, retransmisión, RTO, temporizadores,
  ventana dinámica ni reensamblado fuera de orden. Un `send` acepta un MSS.
- Sin IPv6, NAT, netfilter, DHCP, DNS ni TLS (parte de userland o fuera de v1).
- netlink solo define cabeceras y validación; sin familias registradas.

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
