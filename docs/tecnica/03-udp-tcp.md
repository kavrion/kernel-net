# 7. UDP y TCP

Parte de la [documentación técnica](../tecnica.md) de kernel-net.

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

La pila usa la apertura activa para `tcp_connect` y la pasiva para
`tcp_listen`/`tcp_accept`; el cierre activo/pasivo y el simultáneo comparten la
misma tabla. `TcpConnection` solo guarda el estado actual; los números de
secuencia, el MSS del peer, el puerto local de la conexión, la cola de
recepción, la ventana anunciada y el flag de actualización de ventana viven en
`stack/tcp.rs`. Cualquier pareja estado/evento no contemplada devuelve
`KernelError::Abi(EPROTO)`.
