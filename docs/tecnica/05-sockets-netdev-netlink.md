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
- `kernel/src/net/tcp_socket.rs` añade `UdpSocket`, `TcpSocket` y `NetSocket`:
  puerto efímero automático, peer conectado, `connect` TCP acotado y liberación
  del puerto en `Drop`.
- Las syscalls 41-53 (`socket`, `bind`, `connect`, `sendto`, `recvfrom`,
  `shutdown`, `getsockname`, `getpeername`) usan `FdObject::Socket`; `listen`,
  `accept`/`accept4` están cableados; `sendmsg`, `recvmsg` y `socketpair`
  devuelven `EOPNOTSUPP`. Este crate ofrece `tcp_listen`/`tcp_accept` y `kernel`
  cablea las syscalls, los handles y las wait queues.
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
