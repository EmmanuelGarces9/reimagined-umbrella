Este repositorio contiene las implementaciones de técnicas de mitigación contra ataques Man-in-the-Middle (ARP Spoofing, Rogue DHCP y escaneos de red) en dos escenarios diferentes: Plano de Control (RYU/POX) y Plano de Datos (P4). Además, contiene varios ejercicios de práctica que se hicieron para entender cómo programar en ambos planos.

##  Escenario Común

Para que la comparación sea justa, los dos escenarios comparten:
*   **Topología:** 1 switch y 4 hosts en Mininet.
*   **H1 (10.0.0.1, puerto 1):** Servidor DHCP (`dnsmasq`). Es el único puerto confiable de la red.
*   **H2, H3, H4 (puertos 2, 3 y 4):** Clientes donde cualquiera puede ser el atacante o la víctima.
*   **Forwarding estático:** Una regla fija por MAC destino (MAC → puerto), sin aprendizaje dinámico. Así el forwarding y el aprendizaje no influyen en los resultados.
*   **MACs fijas:** `00:00:00:00:00:0X` para el host `hX` (ej. h1 -> 10.0.0.1 / 00:00:00:00:00:01; h2 -> 10.0.0.2 / 00:00:00:00:00:02).

---

##  Técnica 1: DHCP Snooping + DAI

**Idea:** El switch construye una tabla de verdad (IP → MAC, puerto) a partir de las respuestas del servidor DHCP legítimo cuando manda el mensaje DHCP ACK. Como este mensaje contiene la IP que se le va a asignar al cliente y su MAC, la tabla se llena así: h2 tendrá la IP 10.0.0.2 con MAC `00:00:...:02` por el puerto 2, h3 tendrá la IP 10.0.0.3 con MAC `00:00:...:03` por el puerto 3, etc.

*   **Mensajes del cliente (Discover, Request):** Se inundan normalmente, y el switch anota en qué puerto está cada cliente para luego construir la tabla.
*   **Respuestas del servidor (Offer, ACK):** Solo se aceptan si llegan por el puerto 1 y se envían directo al puerto del cliente (porque ya se guardó antes). El mensaje ACK es el que se usa para llenar la tabla de verdad. 
*   **Rogue DHCP:** En caso de que un host que no sea h1 monte un servidor DHCP, será bloqueado por el switch ya que h1 es el único puerto confiable.

**Validación de ARP:** Cada ARP de un puerto no confiable se valida con las siguientes reglas:
1.  La MAC de Ethernet debe ser igual a la MAC del ARP (coincidencia entre cabecera de Capa 2 y el payload del ARP).
2.  La IP debe tener un *binding* en la tabla de verdad (si no, el host evadió al servidor DHCP y está usando IP estática).
3.  La MAC y el puerto deben coincidir con la entrada de la tabla (principalmente para validar Replies sanos y detectar Spoofing).

**Detección:** ARP Spoofing (`arpspoof`), hosts con IP estática (evasión de DHCP) y servidores DHCP falsos. La detección ocurre siempre en el primer paquete malicioso.

###  ¿Dónde se valida?

| Plano | ¿Dónde se valida? |
| :--- | :--- |
| **P4 (Datos)** | En el pipeline del switch, con ayuda de registros donde los índices de estos registros son el último octeto de la IP. (ver ejemplo abajo) |
| **Ryu (Control)** | En el controlador: cada ARP y cada respuesta DHCP sube con un `PacketIn` y se arma la tabla de verdad con un diccionario en Python. |

###  Ejemplo de uso de registros en P4
Cuando el servidor DHCP le asigna a h3 la IP `10.0.0.3`, el índice que se usa en los registros es el último octeto: 3. Y se escribe en 3 registros:
```text
register_isValid[3]    = 1                     (registro para determinar si un cliente pidio ip al servidor dhcp o usa ip estatica: 0 v 1) 
register_clientMac[3]  = 00:00:00:00:00:03     (registro para guardar las MACS reales)
register_clientPort[3] = 3                     (registro para guardar su puerto)
```
Cuando después llega un ARP que dice "soy 10.0.0.3 y esta es mi mac: X", el switch toma el último octeto de la ip que dice ser: 3, y compara la informacion del ARP con los registros.

Se hizo de esta forma debido a que en P4 no se pueden crear diccionarios, ni bucles, ni nada que facilitara la creación de la tabla de verdad, por lo que esta técnica tiene una limitación y es que en una red que no sea /24 podría tener problemas con los índices de los registros y tendría que migrarse a una solución dictada por funciones hash en vez de la implementada 


## Técnica 2: Detección basada en flujos

**Idea:** en lugar de validar identidades, esta técnica analiza el **comportamiento**. El switch cuenta cuántos ARP envía cada puerto dentro de una ventana de tiempo, y si un puerto supera un umbral, se bloquea.

Los Requests y los Replies se cuentan por separado, con ventanas distintas, porque los ataques se comportan distinto:

- **Requests:** ventana de **1 segundo** y umbral de **10 paquetes**. Detecta escaneos de red: un escaneo es una ráfaga rápida (`nmap` manda cientos de Requests por segundo), así que basta una ventana corta.
- **Replies:** ventana de **15 segundos** y umbral de **6 paquetes**. Detecta el spoofing: `arpspoof` es lento y sostenido (un Reply cada 2 segundos), así que se necesita una ventana larga para acumularlo.

El puerto 1 (servidor DHCP) no se cuenta, igual que un puerto confiable en Cisco.

Los umbrales se fijaron midiendo el tráfico ARP sano de la red(usando tcpdump): en el peor caso sano, un puerto envió 3 Requests en 1 s y 6 Replies en 15 s (caso atipico).

**Detecta:** escaneos de red (`nmap`), `arpspoof` e inundaciones de ARP. En las pruebas, el escaneo se bloqueó en el Request 11 y `arpspoof` en el Reply 7.

### ¿Dónde se valida?

| Plano | ¿Dónde se valida? |
| :--- | :--- |
| **P4 (datos)** | En el pipeline del switch, paquete por paquete. Se usan 2 registros por puerto para guardar el conteo de request y reply, y tambien se guarda el inicio de la ventana, con el reloj del switch (`ingress_global_timestamp`). El bloqueo ocurre en el mismo paquete que supera el umbral. |
| **Ryu (control)** | El switch cuenta los ARP con dos reglas por puerto (una para request y otra para reply). El controlador consulta esos contadores cada 1 s, calcula cuántos llegaron desde la consulta anterior y decide. El bloqueo ocurre en la siguiente consulta, hasta 1 s después de que se supera el umbral. |

### Lógica de tiempo en P4:

El switch no tiene temporizadores: el programa solo se ejecuta cuando llega un paquete. Por eso la ventana se reinicia cuando llega el primer paquete después de que la ventana terminó.

la logica es la siguiente:

```text
tiempo_actual = ingress_global_timestamp

Si (tiempo_actual - tiempo_inicio > VENTANA):
    tiempo_inicio = tiempo_actual   # empieza una ventana nueva
    contador = 1                    # primer paquete de la nueva ventana
Si no:
    contador = contador + 1         # sigue en la misma ventana

Si (contador > UMBRAL):
    reg_blocked[puerto] = 1         # bloquea el puerto
```

### Lógica en Ryu (consulta periódica)

Cada segundo, el controlador pide las estadísticas de las reglas de conteo:

- **Requests:** resta el contador actual menos el de la consulta anterior. Si llegaron más de 10, bloquea el puerto.
- **Replies:** guarda las últimas 16 lecturas (15 s). Si entre la primera y la última llegaron más de 6, bloquea el puerto. Esta ventana es deslizante: siempre mira los últimos 15 s.
