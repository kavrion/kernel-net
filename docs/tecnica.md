# kernel-net — documentación técnica

**Versión:** 0.2 · **Estado:** implementación parcial con 49 tests de host

## 1. Arquitectura

La pila está modelada como módulos independientes, no como un pipeline único
conectado. Cada capa sabe parsear/construir su formato y se puede testear sin
hardware:

```text
SocketTable ── trait Socket   (sin implementaciones UDP/TCP conectadas)

      capa de transporte (módulos sueltos)
        ├── TcpHeader + TcpState/TcpEvent      (máquina de estados, sin timers)
        ├── UdpHeader                          (cabecera)
        └── (ICMP: pendiente, solo constante)

      IPv4 header/checksum/fragment flag
        │
  ARP cache ── Ethernet header
        │
    trait NetDevice
        └── LoopbackDevice (hoy)
            virtio-net (futuro, en kernel-drivers)
```

No hay todavía un `Stack` que reciba un frame de un `NetDevice`, lo pase por
Ethernet/ARP/IPv4 y lo entregue a un socket. Tampoco hay transmisión: los
builders escriben en buffers del llamador y el envío real corresponde al driver.

## 2. Módulos

| Módulo | Contenido |
|---|---|
| `addr` | `Ipv4Addr`, `MacAddr`, parseo estricto, `Display` y clasificación |
| `checksum` | Checksum de Internet RFC 1071 |
| `ethernet` | Cabecera Ethernet II de 14 bytes y EtherTypes |
| `arp` | Paquete ARP Ethernet/IPv4 y caché con expiración |
| `ipv4` | Cabecera IPv4, longitudes, checksum y detección de fragmentos |
| `udp` | Cabecera UDP de 8 bytes |
| `tcp` | Cabecera TCP, estados y eventos; sin retransmisión ni timers |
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

`carry_fold` pliega un acumulador de 32 bits; es la pieza reutilizable para
futuras sumas con pseudo-cabecera.

## 5. Ethernet y ARP

`EthernetHeader` son 14 bytes: MAC destino, MAC origen y EtherType big-endian.
`parse` devuelve cabecera y payload; `build` escribe cabecera + payload y no
añade el padding a 60 bytes (lo hace el driver). Los buffers cortos devuelven
`InvalidArgument`.

`ArpPacket` son 28 bytes con `htype=1`, `ptype=0x0800`, `hlen=6` y `plen=4`;
`parse` rechaza combinaciones distintas con `Corrupted` y operaciones
desconocidas con `NotSupported`.

`ArpCache` es un `Vec` acotado:

- `insert(ip, mac, now)` purga primero las entradas expiradas, refresca una
  entrada existente o añade una nueva;
- si está llena, desaloja la entrada de `updated_at` más antiguo;
- `lookup(ip, now)` purga primero las entradas con edad `>= timeout_ticks`;
- `remove`, `expire`, `len`, `entries` para diagnóstico.

Los ticks son abstractos; por convención, segundos. Capacidad por defecto 64 y
timeout 300 ticks. La caché no genera tráfico ARP: solo almacena lo que le
inserta el llamador.

## 6. IPv4

Cabecera `repr(C)` de 20 bytes. `parse` valida:

1. longitud mínima 20;
2. versión 4;
3. IHL entre 5 y 15;
4. `header_len <= buf.len()`;
5. `total_len >= header_len` y `total_len <= buf.len()`.

El payload devuelto se recorta a `total_len`, ignorando padding Ethernet. La
validación del checksum es independiente (`verify_header_checksum`) para no
rechazar capturas con offload. `is_fragment` mira MF y el offset, ignorando DF;
no hay reensamblado de fragmentos.

`write_to` zeroa los bytes de opciones si `ihl > 5` y no las interpreta.
`compute_checksum` serializa la cabecera, pone el checksum a cero y aplica RFC
1071.

## 7. UDP y TCP

`UdpHeader` son 8 bytes. `parse` exige `len >= 8` y `len <= buf.len()`, y
devuelve el payload recortado a `len`. `UdpHeader::new` rechaza longitudes que
no caben en `u16`. No hay cálculo de checksum UDP con pseudo-cabecera.

`TcpHeader` son 20 bytes mínimos; el offset de datos sale del nibble alto de
`data_offset_flags` (bytes 12-13). `parse` acepta offsets de 20 a 60 bytes y
rechaza el resto con `Corrupted`; el payload empieza en `data_offset`. Las
opciones no se interpretan y `write_to` zeroa sus bytes.

La máquina de estados cubre:

- apertura activa (`Closed -> SynSent -> Established`);
- apertura pasiva (`Closed -> Listen -> SynRecv -> Established`);
- cierre activo (`FinWait1 -> FinWait2 -> TimeWait`, y `TimeWait -> Closed` por
  timeout);
- cierre pasivo (`CloseWait -> LastAck -> Closed`);
- cierre simultáneo (`Closing -> TimeWait`);
- `Rst` cierra desde cualquier estado;
- timeouts desde `SynSent`, `SynRecv`, `FinWait1`, `FinWait2` y `TimeWait`.

`TcpConnection` solo guarda el estado actual; no hay números de secuencia,
ventanas, retransmisión, RTO ni temporizadores reales. Cualquier pareja
estado/evento no contemplada devuelve `KernelError::Abi(EPROTO)`.

## 8. Sockets, netdevice y loopback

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

No hay implementaciones de socket UDP/TCP conectadas a la pila ni wait queues;
el bloqueo y la integración con syscalls pertenecen a `kernel`, no a este crate.

`NetDevice` expone nombre, MAC, MTU, flags, `send` y `recv`; los métodos de
envío/recepción por defecto devuelven `NotSupported`. `LoopbackDevice` usa MTU
65536, MAC cero, cola `VecDeque` protegida por `SpinLock`, límite de 256 frames
y errores `ENETDOWN`, `EMSGSIZE` y `ENOBUFS`. Al bajar la interfaz se vacía la
cola; un buffer de recepción demasiado pequeño devuelve `EMSGSIZE` y no consume
el frame.

## 9. netlink

`NlMsgHeader` son 16 bytes little-endian. `NetlinkMessage::parse` valida
`len >= 16` y `len <= buf.len()` y devuelve el payload. `NlAttrHeader` son 4
bytes; `aligned_len()` redondea a múltiplos de 4 con `align()`.

Están definidos los flags `nlmsg_flags` y algunos tipos (NOOP, ERROR, DONE,
OVERRUN, `RTM_*LINK`), pero no hay familias ni atributos concretos
implementados ni registro de netlink en el kernel.

## 10. Tests

| Módulo | Tests | Cubre |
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
| **Total** | **49** | |

Son tests de host en `#[cfg(test)]` dentro de cada módulo. No hay carpeta
`tests/` ni tests de integración en este repo.

## 11. Limitaciones

- Sin pipeline de recepción/transmisión ni registro de protocolos.
- Sin ICMP (solo la constante `IPPROTO_ICMP`).
- Sin checksum UDP/TCP con pseudo-cabecera.
- Sin reensamblado de fragmentos IPv4.
- Sin sockets UDP/TCP conectados a la pila, wait queues ni integración con
  syscalls.
- Sin retransmisión, RTO, ventanas ni temporizadores TCP.
- Loopback no inyecta en IPv4/ICMP; ARP no genera tráfico.
- Sin `virtio-net` ni ningún driver: eso pertenece a `kernel-drivers`.
- Sin IPv6, NAT, netfilter, DHCP, DNS ni TLS (parte de userland o fuera de v1).
- netlink solo define cabeceras y validación.

## 12. Dependencias y seguridad

```text
kernel-net -> kernel-abi, kernel-core
```

- Sin crates externos.
- `#![forbid(unsafe_code)]`: no hay `unsafe` en el crate.
- Errores tipados (`KernelError`) y `errno` de `kernel-abi`; no se define una
  tabla de syscalls aquí.
- Los buffers son del llamador; los parsers validan longitudes antes de cortar
  y devuelven `InvalidArgument`/`Corrupted`/`NotSupported` según el caso.
