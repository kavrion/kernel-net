# Próximos pasos

Detalle canónico: [`tecnica/06-tests-limites-seguridad.md`](tecnica/06-tests-limites-seguridad.md)
§12 y [`estructura.md`](estructura.md) «Qué no debe entrar».

1. Checksum UDP de salida y reensamblado de fragmentos IPv4.
2. netlink: FIB mutable/rutas multipath, TLVs de ACK extendido, hotplug
   dinámico de otros subsistemas, uevent escribible general y fuzzing de
   payloads. El inventario/provider de `ROUTE`, `SOL_NETLINK`,
   `NETLINK_PKTINFO`, `MSG_PEEK|MSG_TRUNC` y `GENERIC` mínimo ya están.
3. Fuzzing de los parsers ARP/IPv4/TCP/DHCP y del demultiplexado de la pila.
4. Ampliaciones TCP opcionales (SACK selectivo, SYN cookies, PMTU y más de un
   MSS por envío); retransmisión/RTO, temporizadores, OOO, window scaling del
   peer, `listen`/`accept`, DHCP con renovación/rebinding y `ping_group_range`
   ya están implementados.
5. Fuera de v1: IPv6, NAT/netfilter, DNS/TLS/HTTP en userland y servidor/relay
   DHCP.

## Pendientes obligatorios del propietario

1. Identidad del kernel Kavrion sin romper la ABI Linux: cerrada (2026-12-17).
2. Reducir el tiempo de arranque: cerrado (~28 s de pared).
3. Garantizar la instalación completa de `xinstall`: cerrada con validación
   post-instalación y autoinstalación `cidata`, confirmada en la ISO online
   final del 2026-12-20.

## Límites a tener en cuenta

- Los sockets ICMP `SOCK_DGRAM` (ping) y `SOCK_RAW` están implementados y
  validados con `ping -c 1` en QEMU; `ping_group_range` se expone en
  `/proc/sys/net/ipv4/ping_group_range`. Quedan los errores ICMP completos
  (type 3/11 se entregan a TCP/UDP; otros tipos solo a `SOCK_RAW`).
- El DNS externo no es verificable en el entorno de pruebas actual.
- LUKS y btrfs quedan fuera del MVP.
- La identidad ya es Kavrion (`uname` `0.1.0-kavrion`); systemd mantiene el
  aviso/taint `old-kernel` por el número 0.1.0 (menor que 5.14), benigno;
  polkit y las ACL de journal tienen limitaciones conocidas.
- La ISO live aún usa el kernel de compatibilidad Arch enmascarado con `quiet`
  (Kavrion no tiene ISO9660, SquashFS ni loop devices).
