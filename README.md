# DNSentinel

Detector de DNS tunneling para Linux hecho en Python, sin librerías externas. Vigila las consultas DNS y avisa cuando alguien está escondiendo datos dentro de ellas para sacarlos de la red sin que el cortafuegos se entere.

Lo he hecho como continuación de mi detector ARP, pero para otro ataque. El nombre junta DNS con "sentinel", centinela, igual que ARP Sentinel.

## Qué es el DNS tunneling

El DNS es un servicio que casi ningún cortafuegos bloquea, porque hace falta para navegar. Un atacante se aprovecha de eso: en vez de mandar los datos robados por un canal normal, los va troceando y los mete dentro del nombre de las consultas DNS. El cortafuegos lo ve como navegación corriente y lo deja pasar.

La pista para cazarlo es que esos nombres no se parecen a un dominio normal. Un dominio de verdad como www.google.com es corto y tiene sentido. Un nombre con datos escondidos sale largo y con pinta aleatoria, porque lleva datos codificados.

## Qué detecta

No se fía de una sola señal. Cada consulta suma puntos por varios motivos y, además, vigila el conjunto:

- Nombres con entropía alta, es decir, con pinta aleatoria
- Etiquetas muy largas
- Tipos de consulta poco comunes como TXT o NULL, que es donde caben más datos
- Muchos subdominios distintos bajo el mismo dominio, que es lo típico de un túnel

Según los puntos, da un AVISO o una ALERTA. Y si un dominio empieza siendo sospechoso y luego se confirma, sube el aviso de AVISO a ALERTA.

## Requisitos

- Python 3.10 o superior
- Para escuchar en vivo, Linux y permisos de root
- Los modos demo y captura funcionan en cualquier sitio y sin root

No hace falta instalar nada, solo usa lo que ya trae Python.

## Cómo se usa

Los comandos se ejecutan desde la carpeta del proyecto.

### Modo demo

Simula tráfico normal y, en medio, un túnel DNS. Es la forma más rápida de verlo, y no necesita root:

```
$ python3 -m dnsentinel --demo
[15:09:16] MODO DEMO: consultas simuladas, no se toca la red
[15:09:16] consulta normal a www.google.com: www.google.com... (A)
[15:09:16] trozo de datos escondido en una consulta TXT: ovzxkylsne6kkoi3j4em... (TXT)
[15:09:16] [AVISO] example.com (puntos: 4) -> nombre con entropía muy alta (4.3 bits) / etiqueta muy larga / tipo de consulta poco común (TXT). Ejemplo: ovzxkylsneijomg6gfaci7bmefeipe.tunel.example.com
[15:09:16] [ALERTA] example.com (puntos: 6) -> nombre con entropía muy alta (4.2 bits) / etiqueta muy larga / tipo de consulta poco común (TXT) / 20 subdominios distintos bajo el mismo dominio. Ejemplo: ebsxgy3pnyiikdjfkfe6bdj2mphbbp.tunel.example.com
```

### Analizar una captura

Si tienes una captura .pcap (por ejemplo hecha con Wireshark o tcpdump), la analiza sin necesidad de root:

```
$ python3 -m dnsentinel --pcap captura.pcap
```

### Vigilar en vivo

```
$ sudo python3 -m dnsentinel -v
```

Para pararlo, Ctrl+C.

### Opciones

- `--demo` para ver la simulación
- `--pcap` para analizar una captura guardada
- `-i` para elegir la interfaz al escuchar en vivo
- `--log alertas.jsonl` para guardar las alertas en un archivo
- `-v` para ver cada consulta
- `--entropy` y `--unique` para ajustar la sensibilidad

## Cómo funciona

1. Lee cada consulta DNS byte a byte: salta los 12 bytes de cabecera y va juntando las etiquetas del nombre hasta sacar el dominio y el tipo.
2. De cada nombre calcula varias señales, sobre todo la entropía de Shannon, que mide lo aleatorio que es un texto. Un texto repetitivo da un número bajo y uno aleatorio da uno alto.
3. Junta esas señales en una puntuación y, aparte, cuenta cuántos subdominios distintos pide cada dominio.
4. Si un dominio pasa del umbral, avisa. Guarda qué nivel ya ha dado de cada dominio para no repetir, pero sí poder subir de AVISO a ALERTA.

Puede leer el tráfico de tres formas: simulado (demo), desde un archivo .pcap o en vivo con un socket raw, que es el mismo tipo de socket que usa mi detector ARP.

## Un caso real: un falso positivo

Cuando probé el detector con mi propio tráfico, navegando con Firefox, me saltó este aviso:

![Falso positivo con un dominio de Mozilla](img/falso-positivo.png)

`firefox-settings-attachments.cdn.mozilla.net` es un dominio legítimo de Firefox, pero tiene el nombre largo y con muchas letras distintas, así que llegó justo a los puntos para avisar. Era un falso positivo.

Para arreglarlo subí el umbral de la entropía de 3.5 a 4.0, porque ahí está la frontera: un nombre con palabras reales largas se queda en 3.8, pero los datos de verdad codificados en un túnel pasan de 4.5. Además ahora distingo entre entropía alta y muy alta, y hago que una sola consulta normal no baste para avisar por sí sola. Con eso, mi navegación normal da cero alertas y el túnel se sigue detectando.

## Limitaciones

- Para saber el dominio se queda con las dos últimas etiquetas, así que no acierta con dominios como los que acaban en .co.uk.
- Un servicio legítimo que use nombres raros, como algunos antivirus o CDN, todavía podría dar algún falso positivo. Por eso combino varias señales en vez de fiarme solo de la entropía.
- En vivo solo funciona en Linux y necesita root. En otros sistemas se usa el modo captura.

## Tests

```
$ python3 -m unittest -v
```

Incluyen un test que construye un .pcap de verdad byte a byte para comprobar que lo lee bien.

## Aviso legal

El DNS tunneling solo se debe probar en una red propia o con permiso. Esta herramienta es para detectarlo, no para hacerlo.

Hecho por SaraySL, 2º ASIR.
