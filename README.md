# Chat cifrado (ECDH X25519 + AES-256-GCM)

Proyecto final de Ciberseguridad — **Opción 3: Chat cifrado**.

Dos instancias del mismo programa se conectan por la red, negocian una clave con
**Diffie-Hellman de curvas elípticas (X25519)**, la ajustan a **256 bits** con
**HKDF-SHA256** y, a partir de ese momento, toda la conversación viaja cifrada con
**AES-256 en modo GCM**. Solo usa la API criptográfica estándar de Java (JCA); no tiene
dependencias externas.

> El informe del proyecto (cómo se hizo, dificultades y conclusiones) está en
> [INFORME.md](INFORME.md).

## Requisitos

- JDK 17 o superior (probado con OpenJDK 21). Comprobar con `java -version` y `javac -version`.
- Dos computadores en la misma red (o uno solo, con dos terminales, para probar).

## Compilar

| Windows | Linux / macOS |
|---|---|
| `compilar.bat` | `./compilar.sh` |

Esto genera `chat-cifrado.jar`.

## Ejecutar

**Computador A (espera la conexión):**

```
java -jar chat-cifrado.jar servidor 5000
```

El programa muestra las IP del equipo, por ejemplo `Su compañero debe conectarse a: 192.168.1.12`.

**Computador B (se conecta):**

```
java -jar chat-cifrado.jar cliente 192.168.1.12 5000
```

Cada uno escribe su nombre, y ya pueden chatear. Opciones:

| Opción | Efecto |
|---|---|
| `puerto` | Puerto TCP (por defecto `5000`) |
| `--nombre X` | Nombre a mostrar; si se omite, se pregunta |
| `--detalle` | Muestra las claves públicas, las claves AES derivadas y cada mensaje cifrado en hexadecimal (útil para la sustentación) |

Comandos dentro del chat: `/huella`, `/ayuda`, `/salir`.

> **Modo de demostración:** `--detalle` muestra claves secretas de la sesión. No lo uses
> para conversaciones sensibles ni compartas su salida.

> **Firewall de Windows:** la primera vez que se ejecuta el servidor, Windows pregunta si
> permite que Java acepte conexiones. Hay que aceptar para **redes privadas**. Si el cliente
> no logra conectarse, esta es casi siempre la causa.

### Verificar que no hay intermediario

Tras la negociación ambos programas muestran una **huella** como `7D7B-8B19-38C4-4E1E`.
Comparar la huella por un canal independiente y confiable (por ejemplo, en persona o
mediante una llamada verificada) permite detectar con alta probabilidad a un intermediario.
Sin esa comparación, Diffie-Hellman por sí solo no autentica a los participantes.

## Pruebas automáticas

| Windows | Linux / macOS |
|---|---|
| `probar.bat` | `./probar.sh` |

```
[OK]    HKDF coincide con el vector de prueba 1 de la RFC 5869
[OK]    Ambos extremos derivan las mismas claves X25519 + HKDF
[OK]    Un mensaje cifrado se descifra igual (con tildes y emojis)
[OK]    Un bit alterado en el texto cifrado es detectado
[OK]    Un mensaje repetido (replay) es rechazado
[OK]    El mismo texto produce cifrados distintos
```

## Cómo funciona

```mermaid
sequenceDiagram
    participant C as Cliente
    participant S as Servidor
    C->>S: conexión TCP
    Note over C,S: Cada uno genera un par de claves X25519 nuevo (efímero)
    C->>S: "CHAT-CIFRADO/1 X25519" + clave pública del cliente
    S->>C: "CHAT-CIFRADO/1 X25519" + clave pública del servidor
    Note over C,S: secreto = X25519(privada propia, pública ajena)<br/>(32 bytes, idéntico en ambos lados, nunca viaja por la red)
    Note over C,S: HKDF-SHA256(secreto, sal = SHA-256(transcripción))<br/>→ clave AES-256 cliente→servidor<br/>→ clave AES-256 servidor→cliente
    C->>S: AES-GCM(nombre)
    S->>C: AES-GCM(nombre)
    C->>S: AES-GCM(mensajes...)
    S->>C: AES-GCM(mensajes...)
```

Formato de cada mensaje en la red:

```
[ longitud: 4 bytes ][ contador: 8 bytes ][ AES-256-GCM(tipo + texto UTF-8) + etiqueta de 16 bytes ]
```

| Mecanismo | Qué protege |
|---|---|
| X25519 efímero | Nadie que escuche la red puede calcular la clave. Las claves se descartan al salir (*forward secrecy*). |
| HKDF-SHA256 | Convierte el secreto de DH en claves uniformes de exactamente 256 bits. |
| Una clave por dirección | Nunca se repite el par (clave, nonce); un atacante no puede devolverle a alguien su propio mensaje. |
| AES-256-GCM | Confidencialidad **e integridad**: cualquier bit alterado hace fallar el descifrado. |
| Contador como nonce y AAD | Detecta mensajes repetidos, eliminados o reordenados. |
| Huella de sesión | Permite detectar un ataque de intermediario. |
| Límite de tamaño de trama | Evita que un par malicioso agote la memoria. |
| Filtro de caracteres de control | El otro extremo no puede manipular la consola con secuencias de escape. |

## Estructura del código

```
src/chat/
  Principal.java          Argumentos, conexión TCP (servidor/cliente) y arranque
  IntercambioClaves.java  ECDH X25519, derivación HKDF y huella de sesión
  Hkdf.java               HKDF-SHA256 (RFC 5869) sobre javax.crypto.Mac
  CanalCifrado.java       Cifrado/descifrado AES-256-GCM con contadores
  Tramas.java             Delimitación de mensajes sobre TCP (longitud + datos)
  SesionChat.java         Conversación: hilo de teclado e hilo de recepción
test/chat/
  PruebasCripto.java      Pruebas automáticas (sin JUnit)
```
