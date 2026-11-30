# Informe técnico: Wireshark – Amenazas y ataques

**Módulo:** 0378 – Seguridad y Alta Disponibilidad · **Actividad:** M0378T1A1 · **Ciclo:** ASIX 2º
**Autor:** Jam Luis Arango Jiménez · **Entorno:** Kali Linux + Wireshark

Informe sobre la serie de tutoriales de Wireshark de Unit 42 (Palo Alto Networks). Cada sección recoge el método, los filtros utilizados, los resultados observados y las capturas de pantalla.

## Índice

1. [Entorno y metodología](#entorno-y-metodología)
2. [Tutorial 1: personalización de columnas](#tutorial-1-personalización-de-columnas)
3. [Tutorial 2: filtros de visualización](#tutorial-2-filtros-de-visualización)
4. [Tutorial 3: identificación de hosts y usuarios](#tutorial-3-identificación-de-hosts-y-usuarios)
5. [Aprendizajes y aspectos importantes](#aprendizajes-y-aspectos-importantes)
6. [Referencias](#referencias)

---

## Entorno y metodología

- **Sistema:** Kali Linux. **Herramienta:** Wireshark con un perfil propio llamado `customized`.
- **Material:** PCAP de los tutoriales de Unit 42, descargados de su repositorio en ZIP protegidos con la contraseña `infected` y extraídos en local.
- **Análisis pasivo:** solo se leen los paquetes. No se visitan dominios ni IP, y no se ejecutan ni abren objetos exportados.
- **Privacidad:** las credenciales, los usuarios y las direcciones de correo de las capturas se han tapado con barras opacas. Los indicadores se escriben con corchetes, por ejemplo `dominio[.]com`.
- **Criterio:** se documenta lo que muestra cada PCAP. La atribución a familias de malware procede del texto de cada tutorial y no se deduce solo de las capturas.

---

## Tutorial 1: personalización de columnas

PCAP: `Wireshark-tutorial-column-setup.pcap` (4065 paquetes).

**Configuración realizada**

- Perfil nuevo `customized`.
- Columnas de tiempo, IP de origen, puerto de origen, IP de destino, puerto de destino, Host e Info.
- Formato de hora en UTC.
- Columna Host con el campo personalizado `http.host or tls.handshake.extensions_server_name`.

**Filtro aplicado**

```wireshark
(http.request or tls.handshake.type eq 1) and !(ssdp)
```

Muestra 70 de 4065 paquetes. Sin excluir SSDP se veían 74. En la captura se observa el equipo `172.16.1.135` y tráfico SSDP a `239.255.255.250:1900`.

![Columnas personalizadas](capturas/t01-01-columnas.png)

![Filtro basic en el PCAP de columnas](capturas/t01-02-filtro-basic.png)

---

## Tutorial 2: filtros de visualización

Cinco PCAP en `Wireshark-tutorial-filter-expressions-5-pcaps.zip`. Se crearon tres botones de filtro:

| Botón | Expresión |
|---|---|
| `basic` | `(http.request or tls.handshake.type eq 1) and !(ssdp)` |
| `basic+` | `(http.request or tls.handshake.type eq 1 or (tcp.flags.syn eq 1 and tcp.flags.ack eq 0)) and !(ssdp)` |
| `basic+dns` | `basic+` más tráfico DNS |

![Botones de filtro](capturas/t02-00-botones-filtro.png)

### PCAP 1: peticiones HTTP repetidas

- `http.request`: 50 de 2659 paquetes. Solo los `POST`: 49 de 2659.
- Tráfico de `10.8.15.101` a `194.55.224[.]9`, con `POST /luiz/five/fre.php` repetido aproximadamente cada minuto.
- Con `tcp.stream eq 14` se ve el `User-Agent` `Mozilla/4.08 (Charon; Inferno)`, las cabeceras, datos binarios y una respuesta `404 Not Found`.
- El tutorial atribuye el tráfico a Loki Bot. El PCAP por sí solo no demuestra la familia.

![http.request](capturas/t02-01-pcap1-http-request.png)

![POST repetidos](capturas/t02-02-pcap1-post.png)

![Flujo tcp.stream 14](capturas/t02-03-pcap1-stream14.png)

### PCAP 2: dominio y TLS sospechoso

- Contadores sobre 5896 paquetes: `basic` 121 (2,1 %), `basic+` 241 (4,1 %) y `basic+dns` 471.
- El equipo `10.7.27.101` consulta `vrondafarih[.]com` a su DNS `10.7.27.1`. La respuesta (0,085 s después) devuelve `139.59.26[.]99` con TTL de 5 s.
- Después hay un `GET /` HTTP a esa IP por el puerto 80, y conexiones TLS repetidas a `2.56.177[.]122:443` con nombres que empiezan por `magizanq` y `magiketc`.
- El tutorial lo relaciona con IcedID.

![basic en PCAP 2](capturas/t02-05-pcap2-basic.png)

![basic+ en PCAP 2](capturas/t02-06-pcap2-basic-plus.png)

![Consulta y respuesta DNS](capturas/t02-07-pcap2-dns.png)

### PCAP 3: DNS dinámico y puerto 7888

- Con `basic` se ven 17 de 2312 paquetes del equipo `10.6.5.101`, sobre todo `Client Hello`.
- `dns.qry.name contains "adaisreal"` muestra 2 paquetes: consulta a los 84,236629 s y respuesta a los 84,274061 s, entre `10.6.5.101` y el DNS `10.6.5.1`.
- `ip.addr == 87.121.221.212 and tcp.port == 7888` muestra 624 paquetes (27,0 %).
- `tcp.port == 7888 and tcp.flags.syn == 1 and tcp.flags.ack == 0` muestra un único SYN a los 84,277665 s, de `10.6.5.101:49684` a `87.121.221[.]212:7888`, 3,6 ms después de la respuesta DNS.
- El tutorial lo asocia con Ave Maria RAT. El dominio es `adaisreal[.]ddns[.]net`.

![basic en PCAP 3](capturas/t02-08a-pcap3-basic.png)

![basic+dns en PCAP 3](capturas/t02-08-pcap3-basic-dns.png)

![Consulta DNS adaisreal](capturas/t02-08-pcap3-dns.png)

![Respuesta DNS](capturas/t02-08-pcap3-dns-respuesta.png)

![Tráfico al puerto 7888](capturas/t02-09-pcap3-tcp-7888.png)

![SYN al puerto 7888](capturas/t02-10-pcap3-syn.png)

### PCAP 4: FTP y exfiltración

PCAP de 457 paquetes. Equipo `10.8.15.101`.

- A los 61,557 s hay un `Client Hello` TLS a `api.ipify[.]org` (`173.231.16.76:443`).
- Consulta DNS a `valvulasthermovalve[.]cl` y respuesta (65,199 s) con `Address: 190.107.177[.]239` y TTL de 5 s.
- A los 65,200 s, un milisegundo después, el SYN de `10.8.15.101:49678` a `190.107.177[.]239:21`.
- `ftp.request.command or (ftp-data and tcp.seq eq 1)` muestra 8 paquetes (1,8 %): `USER`, `PASS`, `OPTS utf8 on`, `PWD`, `TYPE I`, `PASV`, `STOR` y un paquete de datos FTP de 743 bytes hacia el puerto 57778.
- El nombre del archivo de `STOR` empieza por `PW_` e incluye el nombre del equipo. Usuario y contraseña viajan en claro: se han ocultado en las capturas.
- El filtro `smtp or dns` da 35 paquetes (7,7 %), todos DNS, y ningún SMTP.

![DNS y HTTPS a ipify](capturas/t02-11a-pcap4-ipify.png)

![Respuesta DNS de valvulasthermovalve](capturas/t02-11-pcap4-dns-respuesta.png)

![SYN al puerto 21](capturas/t02-11b-pcap4-syn-21.png)

![Comandos FTP (datos sensibles ocultos)](capturas/t02-12-pcap4-ftp.png)

![smtp or dns en PCAP 4](capturas/t02-13-pcap4-smtp-dns-sin-smtp.png)

### PCAP 5: spambot (DNS y SMTP)

PCAP de 6994 paquetes. Equipo `10.3.16.101`, DNS `10.3.16.2`.

- `smtp or dns`: 1258 paquetes (18,0 %), con muchas consultas DNS a servidores de correo y sesiones SMTP, algunas con respuesta `No such name`.
- `smtp.req.command`: 45 paquetes (0,6 %). El cliente se identifica con `EHLO [127.0.0.1]`.
- `smtp contains "STARTTLS" and ip.src == 10.3.16.101`: 9 peticiones `STARTTLS` a 9 servidores distintos (puertos 587 y 25), entre los 0,78 s y los 141,9 s: `62.149.128[.]203`, `67.23.238[.]105`, `108.167.188[.]15`, `108.179.192[.]192`, `189.113.166[.]22`, `119.161.103[.]251`, `103.82.240[.]60`, `202.6.21[.]32` y `191.6.216[.]63`.
- La sesión con `27.121.3[.]241:587` se autentica con `AUTH PLAIN` y repite `MAIL FROM` y `RCPT TO` para muchos destinatarios. Remitente, destinatarios y credencial están ocultos.
- `smtp.data.fragment`: 7 mensajes entre los 135,02 s y los 141,85 s.
- El tutorial lo identifica como tráfico de un spambot.

![smtp or dns](capturas/t02-14-pcap5-smtp-dns.png)

![Comandos SMTP (datos ocultos)](capturas/t02-15-pcap5-smtp-ocultado.png)

![STARTTLS](capturas/t02-15b-pcap5-starttls.png)

![Mensajes SMTP](capturas/t02-16-pcap5-data-fragment.png)

### Práctica adicional: DHCP en el PCAP 1

En `Wireshark-tutorial-filter-expressions-1-of-5.pcap`, el filtro `dhcp` muestra un `DHCP Request` y su `ACK`. La MAC del cliente es `78:c2:3b:b8:93:e8` y la IP solicitada, `10.8.15.101`.

![DHCP de práctica](capturas/t02-extra-dhcp.png)

---

## Tutorial 3: identificación de hosts y usuarios

### PCAP 1: equipo Apple

PCAP de 1062 paquetes.

- `dhcp`: 2 paquetes (0,2 %). Un `DHCP Request` y un `DHCP ACK` (de `172.16.1.1` a `172.16.1.38`), con el mismo Transaction ID.
- El cliente tiene la MAC `f8:ff:c2:04:a5:7b`, que Wireshark resuelve como Apple. Pide la IP `172.16.1[.]38` y su opción 12 (`Host Name`) es `jeremiahs-MBP`.
- `nbns`: 11 paquetes de `172.16.1.38` al broadcast `172.16.1.255` con el nombre `JEREMIAHS-MBP<00>`. Coincide con el de DHCP.

![basic](capturas/t03-01-pcap1-basic.png)

![DHCP](capturas/t03-02-dhcp.png)

![NBNS](capturas/t03-03-nbns.png)

### PCAP 2: equipo Windows

PCAP de 422 paquetes.

- `nbns`: 22 paquetes (5,2 %) de `172.16.1.101`, con MAC `78:c2:3b:b8:93:e8`.
- Registra el nombre `DESKTOP-HVKYP4S` y el grupo `WORKGROUP`. El prefijo `DESKTOP-` es típico de Windows.

![NBNS en PCAP 2](capturas/t03-04-pcap2-nbns.png)

### PCAP 3: sistema operativo y navegador

- `http.accept_language` lista las peticiones `GET` del cliente `172.16.1.141`.
- En el flujo `tcp.stream eq 203`: `GET /statehistoricalparks/` a `outdoornebraska[.]gov` (`164.119.160[.]135:80`), con `User-Agent` `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/110.0.0.0 Safari/537.36 Edg/110.0.1587.69`.
- Indica Windows 10 u 11 de 64 bits con Microsoft Edge 110. Ambas versiones de Windows comparten `NT 10.0`.
- La respuesta es `HTTP/1.1 200 OK` de un servidor `Apache/2.4.6 (CentOS)` con `PHP/7.4.30`.
- `kerberos.CNameString` permite ver el nombre de usuario como columna (oculto en la captura).

![Peticiones HTTP](capturas/t03-05-pcap3-http.png)

![User-Agent en el flujo TCP](capturas/t03-06-useragent.png)

![Kerberos (usuario oculto)](capturas/t03-07-kerberos.png)

---

## Aprendizajes y aspectos importantes

- **Columnas y botones de filtro** aceleran la revisión de un PCAP. `basic`, `basic+` y `basic+dns` dan tres niveles de detalle: peticiones y TLS, más SYN, más DNS.
- **Correlacionar tiempos** (DNS, SYN y primera petición) ayuda a unir un dominio con una conexión.
- **Los patrones de tráfico** cuentan: peticiones repetidas a intervalos regulares, DNS dinámico con puertos poco habituales, FTP en claro y muchas conexiones SMTP a servidores distintos.
- **El texto claro expone datos:** FTP y `AUTH PLAIN` revelan credenciales, por eso se ocultan antes de publicar.
- **Identificar un host:** conviene cruzar MAC, IP y nombre (DHCP y NBNS), y no fiarse de un único dato. El `User-Agent` es una pista, no una prueba.
- **Rigor:** una captura demuestra lo que muestra. Las etiquetas de malware proceden de los tutoriales.
- **Seguridad del análisis:** se trabaja de forma pasiva, sin abrir dominios ni ejecutar objetos.

## Referencias

- [Customizing Wireshark: changing column display](https://unit42.paloaltonetworks.com/unit42-customizing-wireshark-changing-column-display/)
- [Wireshark Tutorial: Display Filter Expressions](https://unit42.paloaltonetworks.com/using-wireshark-display-filter-expressions/)
- [Wireshark Tutorial: Identifying Hosts and Users](https://unit42.paloaltonetworks.com/using-wireshark-identifying-hosts-and-users/)
- [Repositorio de PCAP de Unit 42](https://github.com/PaloAltoNetworks/Unit42-Wireshark-tutorials)
