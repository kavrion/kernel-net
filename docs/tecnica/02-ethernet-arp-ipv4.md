# Ethernet, ARP e IPv4

Parte de la [documentación técnica](../tecnica.md) de kernel-net.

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

El módulo `icmp` define `IcmpHeader` (tipo, código, checksum, id y secuencia,
longitudes y byte order), `build_echo`, `refresh_checksum` y
`prepare_ping_message` (reescritura del id con el del socket y recálculo de
checksum). La pila valida el checksum de todos los mensajes ICMP aceptados,
responde a echo request (`type 8`, `code 0`) reescribiendo el tipo a 0 y
entregando la copia completa de los paquetes a los sockets `SOCK_RAW`; los
echo reply (`type 0`) se demultiplexan por id hacia el socket ping
`SOCK_DGRAM` correspondiente. Los mensajes de error y otros tipos solo se
entregan a `SOCK_RAW`. `IPPROTO_ICMP` sigue siendo la constante de despacho.
