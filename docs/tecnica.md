# kernel-net — documentación técnica

**Versión:** 0.1 · **Estado:** implementación parcial con tests de host

---

## 1. Arquitectura

```
app / syscall layer
        │
        ▼
   SocketTable ── trait Socket
        │
        ▼
  UDP / TCP / ICMP        (TCP: state machine)
        │
        ▼
      IPv4                  (header, checksum, TTL)
        │
        ▼
  ARP cache ── Ethernet
        │
        ▼
    NetDevice ── LoopbackDevice (hoy)
              └─ virtio-net (futuro)
```

Cada capa es independiente y testeable: las cabeceras se parsean y construyen
sin tocar hardware.

## 2. Módulos

| Módulo | Contenido |
|---|---|
| `addr` | `Ipv4Addr`, `MacAddr`, parseo estricto y `Display` |
| `checksum` | Checksum de Internet RFC 1071 |
| `ethernet` | Cabecera Ethernet II de 14 bytes |
| `arp` | Paquete ARP Ethernet/IPv4 y caché con expiración |
| `ipv4` | Cabecera IPv4, longitudes, checksum y fragmentos |
| `udp` | Cabecera UDP de 8 bytes |
| `tcp` | Cabecera TCP y máquina de estados |
| `socket` | Trait `Socket`, direcciones y tabla de descriptores |
| `netdev` | Trait `NetDevice` y flags `IFF_*` |
| `loopback` | Interfaz `lo` en memoria |
| `netlink` | `nlmsghdr`, `nlattr` y alineación |

## 3. Direcciones

`Ipv4Addr` es `repr(transparent)` sobre `[u8; 4]` en orden de red.
`parse` acepta solo cuatro componentes decimales de 1 a 3 dígitos y rango
0..=255. `to_u32`/`from_u32` usan big-endian.

`MacAddr` es `repr(transparent)` sobre `[u8; 6]`. `parse` exige exactamente
`xx:xx:xx:xx:xx:xx` o `xx-xx-...` con separador consistente y hexadecimal de
dos dígitos. `Display` siempre usa minúsculas y `:`.

## 4. Checksum

`internet_checksum` suma palabras de 16 bits en big-endian, pliega acarreos y
devuelve el complemento a uno. `verify_checksum` comprueba que el resultado
sobre datos que ya incluyen el campo checksum sea 0. Vector de referencia:
cabecera IPv4 `4500 0073 ...` sin checksum produce `0xb861`.

## 5. Ethernet y ARP

`EthernetHeader` son 14 bytes: MAC destino, MAC origen y EtherType big-endian.
`parse` devuelve cabecera y payload; `build` escribe cabecera + payload (el
padding a 60 bytes lo añade el driver).

`ArpPacket` son 28 bytes con `htype=1`, `ptype=0x0800`, `hlen=6` y `plen=4`;
`parse` rechaza combinaciones distintas con `Corrupted` y operaciones
desconocidas con `NotSupported`.

`ArpCache` es un `Vec` acotado:

- `insert(ip, mac, now)` refresca una entrada existente o añade una nueva;
- si está llena, desaloja la entrada de `updated_at` más antiguo;
- `lookup(ip, now)` purga primero las entradas con edad `>= timeout_ticks`;
- `remove`, `expire`, `len`, `entries` para diagnóstico.

Los ticks son abstractos; por convención, segundos.

## 6. IPv4

Cabecera `repr(C)` de 20 bytes. `parse` valida:

1. longitud mínima 20;
2. versión 4;
3. IHL entre 5 y 15;
4. `header_len <= buf.len()`;
5. `total_len >= header_len` y `total_len <= buf.len()`.

El payload devuelto se recorta a `total_len`, ignorando padding Ethernet. La
validación del checksum es independiente (`verify_header_checksum`) para no
rechazar capturas con offload. `is_fragment` mira MF y el offset, ignorando DF.

## 7. UDP y TCP

`UdpHeader` son 8 bytes; `parse` exige `len >= 8` y `len <= buf.len()`.
`UdpHeader::new` rechaza longitudes que no caben en `u16`.

`TcpHeader` son 20 bytes mínimos; el offset de datos sale del nibble alto de
`data_offset_flags` (bytes 12-13). Se aceptan opciones hasta 60 bytes y el
payload empieza en `data_offset`.

La máquina de estados cubre:

- apertura activa (`Closed -> SynSent -> Established`);
- apertura pasiva (`Closed -> Listen -> SynRecv -> Established`);
- cierre activo (`FinWait1 -> FinWait2 -> TimeWait -> Closed`);
- cierre pasivo (`CloseWait -> LastAck -> Closed`);
- cierre simultáneo (`Closing -> TimeWait`);
- `Rst` cierra desde cualquier estado.

Cualquier otra pareja devuelve `KernelError::Abi(EPROTO)`.

## 8. Sockets y netdevice

`Socket` es object-safe y usa `&self`: cada implementación sincroniza sus
colas. `SocketTable` asigna descriptores desde 3, rechaza duplicados, devuelve
`EMFILE` al llenarse y `EBADF` para descriptores inexistentes.

`NetDevice` expone nombre, MAC, MTU, flags, `send` y `recv`. `LoopbackDevice`
usa MTU 65536, MAC cero, cola `VecDeque` protegida por `SpinLock`, límite de
256 frames y errores `ENETDOWN`, `EMSGSIZE`, `ENOBUFS`.

## 9. netlink

`NlMsgHeader` son 16 bytes little-endian. `NetlinkMessage::parse` valida
`len >= 16` y `len <= buf.len()`. `NlAttrHeader` son 4 bytes;
`aligned_len()` redondea a múltiplos de 4. No hay familias ni atributos
concretos implementados.

## 10. Tests

| Test | Cubre |
|---|---|
| `addr::tests::*` | parseo/Display IPv4 y MAC, casos inválidos |
| `checksum::tests::*` | vector conocido, corrupción, longitud impar |
| `ethernet::tests::*` | roundtrip, buffers cortos, layout |
| `arp::tests::*` | caché, expiración, capacidad, paquete, layout |
| `ipv4::tests::*` | versión/IHL/longitudes, checksum, fragmentos |
| `udp::tests::*` | roundtrip y longitudes inválidas |
| `tcp::tests::*` | apertura/cierre activo y pasivo, `EPROTO`, cabecera |
| `socket::tests::*` | alta/baja de descriptores, `EMFILE`, `EBADF` |
| `loopback::tests::*` | MTU, roundtrip, cola, down |
| `netlink::tests::*` | longitudes, alineación, atributos |

## 11. Limitaciones y próximos pasos

- Sin checksum UDP/TCP con pseudo-cabecera.
- Sin retransmisión, RTO, ventanas ni TIME_WAIT temporizado real.
- Sin sockets UDP/TCP conectados a la pila ni wait queues.
- Loopback no inyecta en IPv4/ICMP todavía.
- ARP no genera tráfico; solo cachea.
- Sin IPv6, fragmentación, NAT, netfilter ni eBPF (fuera de v1).
- netlink solo define cabeceras.
