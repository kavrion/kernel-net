# Próximos pasos

Detalle canónico: [`tecnica/06-tests-limites-seguridad.md`](tecnica/06-tests-limites-seguridad.md)
§12 y [`estructura.md`](estructura.md) «Qué no debe entrar».

1. Retransmisión TCP con RTO/backoff, temporizadores, window scaling y
   reensamblado de segmentos fuera de orden (la ventana de recepción ya es
   dinámica y emite actualizaciones al drenar).
2. Mantener/documentar `listen`/`accept` en `kernel` (ya cableados) y cubrir
   renovación DHCP, DNS y `setsockopt` sobre el API no bloqueante de este crate.
3. Checksum UDP de salida y reensamblado de fragmentos IPv4.
4. Aplicación de DHCP al arranque, temporizadores de descubrimiento/renovación
   y DNS; el códec y la máquina de estados ya viven aquí.
5. IPv6 fuera de v1 y netlink con `KOBJECT_UEVENT`/`ROUTE`/`GENERIC` mínimo:
   loopback, rutas, vecinos, hotplug, provider, opciones `SOL_NETLINK`,
   `NETLINK_PKTINFO` y `MSG_PEEK|MSG_TRUNC` ya están; el provider real se
   conecta en `kernel/src/net/route.rs` con rutas derivadas de la configuración
   de arranque, pero falta una tabla FIB mutable y ACK extendido con TLVs.
6. Fuzzing de los parsers ARP/IPv4/TCP/DHCP y del demultiplexado de la pila.

## Pendientes obligatorios del propietario

1. Identidad del kernel Kavrion sin romper la ABI Linux: cerrada (2026-12-17).
2. Reducir el tiempo de arranque: cerrado (~28 s de pared).
3. Garantizar la instalación completa de `xinstall`: cerrada con validación
   post-instalación y autoinstalación `cidata`.

## Límites a tener en cuenta

- Los sockets ICMP `SOCK_DGRAM` (ping) y `SOCK_RAW` están implementados y
  validados con `ping -c 1` en QEMU; quedan los errores ICMP/otros tipos y
  exponer `ping_group_range` en `/proc/sys/net/ipv4/ping_group_range`.
- El DNS externo no es verificable en el entorno de pruebas actual.
- LUKS y btrfs quedan fuera del MVP.
- La identidad ya es Kavrion (`uname` `0.1.0-kavrion`); systemd mantiene el aviso/taint `old-kernel` por el número 0.1.0 (menor que 5.14), benigno.
