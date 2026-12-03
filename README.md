# Buzón cifrado · App del Inspector BOOM

Aquí llegan los reportes que envía el inspector desde la App del Inspector. **Todo está cifrado** desde el celular
(ECDH P-256 + HKDF-SHA256 + AES-256-GCM): sin la llave privada nadie puede leer los reportes ni ver las fotos.
La llave privada no está en este repositorio.

- `entrantes/<id>/llave.json`: llave pública efímera del envío (no permite descifrar por sí sola).
- `entrantes/<id>/*.bin`: reporte y fotos cifrados.
- `importar.mjs`: lo usa la tarea programada que importa los reportes a la plataforma de Reporte de novedades.

La app borra del buzón cada envío 15 días después de enviado. No edites ni borres archivos a mano.
