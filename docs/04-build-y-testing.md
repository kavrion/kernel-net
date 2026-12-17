# Cómo probar

Detalle canónico: [`tecnica/06-tests-limites-seguridad.md`](tecnica/06-tests-limites-seguridad.md) §11.

Desde la raíz del workspace:

```bash
cargo test -p kernel-net
cargo check -p kernel-net
```

`tests/` contiene los tests de integración de la pila con un `NetDevice` fake.
Los smokes de red de guest están en `kernel-tests/qemu/net-smoke.py` (UDP echo)
y `kernel-tests/qemu/tcp-smoke.py` (TCP echo), con QEMU user-mode networking y
un dispositivo virtio-net legacy.

## Validación local vigente

La última validación en local pasó sin errores:

- `cargo test` del workspace; `kernel-net` aporta 183 tests de host (126
  unitarios y 57 de integración).
- Clippy para host y UEFI.
- `cargo fmt`.

## Resultado QEMU/OVMF

La última ejecución de QEMU/OVMF tardó ~28 s de pared (250ms kernel + 24.897s userspace). NetworkManager muestra `lo` y
`eth0` como connected (externally); `ip a`, `ip route` y las pruebas HTTP/TCP
contra `10.0.2.2` funcionan; validación post-instalación superada; `polkit.service` falla en el perfil
`core` mínimo (falta `polkitd`), limitación conocida; el único `errno`
observado es `enosys` (467), benigno.

`ping` no funciona porque faltan sockets ICMP `SOCK_DGRAM`/`SOCK_RAW`; el DNS
externo no es verificable en este entorno.
