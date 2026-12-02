# Informe — Proyecto final: Chat cifrado

**Curso:** Ciberseguridad
**Opción desarrollada:** 3. Chat cifrado
**Integrantes:**

- Brandon Alexis Franco
- Juan Sebastián Botero

**Fecha de entrega:** 2 de diciembre

---

## 1. Objetivo

Construir un programa de chat en Java en el que dos instancias, ejecutándose en
computadores distintos, se conecten por la red, negocien una clave secreta mediante
Diffie-Hellman y cifren toda la conversación posterior con AES usando una clave de 256 bits.
Todo con la API criptográfica estándar de Java (JCA/JCE).

## 2. Cómo hicimos el programa

### 2.1 Decisiones de diseño

**Un solo programa, dos modos.** La consigna habla de "dos instancias del programa", así
que no separamos cliente y servidor en proyectos distintos: el mismo `chat-cifrado.jar` se
ejecuta como `servidor` (espera la conexión) o como `cliente` (la inicia). Después de
conectarse, los dos extremos son iguales.

**Diffie-Hellman de curvas elípticas, curva X25519.** La consigna permite DH tradicional o
de curvas elípticas. Elegimos curvas elípticas, y en particular X25519 (RFC 7748), porque:

- Con claves de 32 bytes ofrece una seguridad (~128 bits) comparable a DH tradicional de
  3072 bits, cuyas claves públicas ocupan cientos de bytes.
- No hay que elegir ni validar parámetros de grupo (primo, generador), que son una fuente
  clásica de errores en DH tradicional.
- Java la soporta de forma nativa desde la versión 11 (`KeyPairGenerator`,
  `KeyAgreement` y `KeyFactory` con el nombre `"X25519"`).

Las claves son **efímeras**: se genera un par nuevo en cada conexión y se descarta al
cerrar. Esto da *forward secrecy*: aunque en el futuro se comprometa un equipo, las
conversaciones pasadas no se pueden descifrar.

**Ajuste de la clave a 256 bits con HKDF.** El secreto que produce X25519 mide 32 bytes,
pero no conviene usarlo directamente como clave AES: no es uniformemente aleatorio. La
práctica recomendada es pasarlo por una función de derivación de claves. Usamos
**HKDF-SHA256** (RFC 5869), que tiene dos pasos:

1. *Extract*: `PRK = HMAC-SHA256(sal, secreto)`. Como sal usamos el hash SHA-256 de la
   "transcripción" (identificador del protocolo + ambas claves públicas), así la clave
   queda ligada a esta conexión concreta.
2. *Expand*: a partir de la PRK se generan **dos** claves de 256 bits, una para cada
   dirección (`cliente→servidor` y `servidor→cliente`).

Java 21 no trae HKDF en su API (se agrega en Java 24), así que lo implementamos en
`Hkdf.java` sobre `javax.crypto.Mac` y lo validamos con el vector de prueba oficial de la RFC.

**AES-256 en modo GCM.** Para el cifrado de mensajes usamos `AES/GCM/NoPadding`. GCM es un
modo **autenticado**: además de cifrar, produce una etiqueta de 128 bits que detecta
cualquier modificación. Esto es importante porque con modos como CBC o CTR un atacante
podría alterar bits del mensaje cifrado sin que el receptor lo notara.

**Nonces basados en contador.** El único requisito crítico de GCM es no repetir nunca el
mismo nonce con la misma clave. Usamos como nonce un contador de 64 bits que aumenta con
cada mensaje; como cada dirección tiene su propia clave, la repetición es imposible. El
contador viaja con el mensaje y se incluye como dato autenticado (AAD). El receptor exige
que sea exactamente el siguiente valor esperado, así que también rechaza mensajes
**repetidos, eliminados o reordenados** por un atacante.

**Huella de sesión contra el ataque de intermediario.** Diffie-Hellman por sí solo no
autentica a las partes: un atacante en medio de la red podría negociar una clave con cada
uno. Para mitigarlo, ambos programas muestran una huella (los primeros 8 bytes del hash de
la transcripción, por ejemplo `7D7B-8B19-38C4-4E1E`). Si los usuarios la comparan por un
canal independiente y confiable y coincide, pueden detectar un intermediario con alta
probabilidad, aunque la comparación no es una garantía absoluta. Es el mismo principio de los "números de
seguridad" de Signal o WhatsApp.

### 2.2 Protocolo

1. El cliente abre una conexión TCP con el servidor.
2. Cada extremo envía el identificador `CHAT-CIFRADO/1 X25519` y su clave pública
   (formato X.509).
3. Cada uno calcula el secreto compartido y deriva las dos claves AES-256 con HKDF.
4. El primer mensaje cifrado de cada lado es su nombre. Si las claves no coincidieran,
   el descifrado fallaría aquí y la sesión no se establecería.
5. A partir de ahí, cada línea escrita se envía como
   `[longitud][contador][AES-GCM(tipo + texto)]`.
6. `/salir` envía un mensaje cifrado de tipo `SALIR` y cierra la conexión.

Como TCP es un flujo de bytes y no de mensajes, cada envío va precedido de su longitud
(`Tramas.java`), con un tope de 64 KiB para que un par malicioso no pueda agotar la memoria.

### 2.3 Organización del código

| Clase | Responsabilidad |
|---|---|
| `Principal` | Interpreta los argumentos, abre la conexión (servidor/cliente) y arranca la sesión |
| `IntercambioClaves` | Genera las claves X25519, hace el acuerdo, deriva las claves y calcula la huella |
| `Hkdf` | HKDF-SHA256 según la RFC 5869 |
| `CanalCifrado` | Cifra/descifra con AES-256-GCM y controla los contadores |
| `Tramas` | Delimita los mensajes sobre TCP |
| `SesionChat` | Interfaz de consola: un hilo para el teclado y otro para recibir |
| `PruebasCripto` | Pruebas automáticas |

### 2.4 Pruebas

Se incluyen pruebas automáticas
(`probar.bat` / `probar.sh`) que verifican:

- HKDF produce exactamente los valores del vector de prueba 1 de la RFC 5869.
- Los dos extremos derivan las mismas claves, de 256 bits, distintas para cada dirección.
- Un texto con tildes, ñ y emojis llega idéntico.
- Si se altera **un solo bit** del mensaje cifrado, el receptor lo rechaza.
- Si un atacante reenvía un mensaje capturado (*replay*), el receptor lo rechaza.
- Cifrar dos veces el mismo texto produce resultados distintos.

El modo `--detalle` muestra las claves públicas intercambiadas, las claves AES derivadas
(en ambos equipos se ve que la clave de envío de uno es la de recepción del otro) y cada
mensaje cifrado en hexadecimal. Lo usamos durante el desarrollo y para la sustentación.

## 3. Dificultades

- **Pasar del secreto de DH a una clave AES de 256 bits.** Al principio pensamos usar el
  secreto directamente o aplicarle solo SHA-256. Investigando vimos que lo recomendado es
  una KDF, y que Java 21 no trae HKDF. Hubo que implementarlo y, para estar seguros de que
  era correcto, compararlo con los vectores de prueba de la RFC 5869.

- **Manejo del vector de inicialización (nonce) en GCM.** Reutilizar un nonce con la misma
  clave en GCM rompe tanto la confidencialidad como la autenticación. Si los dos extremos
  usaran la misma clave y ambos empezaran su contador en 1, el primer mensaje de cada uno
  tendría el mismo nonce. Lo resolvimos derivando una clave distinta para cada dirección.

- **TCP no conserva los límites de los mensajes.** Un `read()` puede devolver medio
  mensaje o dos mensajes juntos, lo que rompía el descifrado de forma intermitente. La
  solución fue anteponer la longitud a cada mensaje y leer con `readFully`.

- **Enviar y recibir al mismo tiempo.** Leer del teclado bloquea el programa, así que no
  se podían mostrar mensajes entrantes mientras el usuario escribía. Separamos la recepción
  en otro hilo y sincronizamos el envío, porque ambos hilos pueden escribir en el socket
  (por ejemplo, al responder un cierre).

- **Cerrar la sesión de forma ordenada.** Cuando el otro usuario sale, el hilo principal
  sigue bloqueado esperando una línea del teclado. Se resolvió con un mensaje cifrado
  explícito de tipo `SALIR` y terminando el proceso desde el hilo receptor.

- **Tildes y ñ en la consola de Windows.** La consola de Windows no usa UTF-8 por defecto,
  así que los acentos llegaban dañados. Ahora el texto siempre viaja en UTF-8 por la red y
  la entrada del teclado se lee con la codificación real de la consola
  (`System.console().charset()`).

- **Pruebas entre dos computadores.** El Firewall de Windows bloqueaba las conexiones
  entrantes hasta permitir Java en redes privadas, y algunas redes (como las de la
  universidad) aíslan a los clientes entre sí. El servidor ahora muestra sus direcciones IP
  para facilitar la conexión.

## 4. Conclusiones

- Diffie-Hellman permite que dos partes que nunca se han comunicado acuerden un secreto
  sobre un canal público, sin transmitirlo. Con curvas elípticas (X25519) se logra con
  claves mucho más pequeñas y una API más sencilla que con DH tradicional.

- El secreto de DH no es una clave lista para usar. Una función de derivación como HKDF lo
  convierte en claves uniformes del tamaño necesario (256 bits) y permite obtener varias
  claves independientes del mismo secreto.

- Cifrar no basta: también hay que **autenticar** los mensajes. AES-GCM, junto con los
  contadores, protege contra modificación, repetición y reordenamiento, no solo contra la
  lectura.

- En la práctica, los errores más peligrosos no están en el algoritmo sino en cómo se usa:
  reutilizar nonces, usar el secreto de DH sin derivarlo o confiar en una clave pública sin
  verificarla. La API de Java ofrece primitivas seguras, pero combinarlas bien es
  responsabilidad del programador.

- Diffie-Hellman sin autenticación es vulnerable a un ataque de intermediario. La huella de
  sesión es una mitigación sencilla y efectiva. Una versión futura podría autenticar las
  claves con certificados o firmas digitales.

## 5. Referencias

- RFC 7748 — *Elliptic Curves for Security* (X25519).
- RFC 5869 — *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*.
- NIST SP 800-38D — *Recommendation for Block Cipher Modes of Operation: GCM*.
- Oracle — *Java Cryptography Architecture (JCA) Reference Guide*.
