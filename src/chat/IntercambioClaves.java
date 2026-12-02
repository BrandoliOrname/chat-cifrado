package chat;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.ProtocolException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/**
 * Negociación de claves con Diffie-Hellman de curvas elípticas (ECDH) sobre la curva
 * X25519 (RFC 7748), y derivación de las claves AES-256 con HKDF-SHA256.
 *
 * <h2>Protocolo</h2>
 * <ol>
 *   <li>Cada extremo genera un par de claves efímero X25519 (nuevo en cada conexión,
 *       lo que da <i>forward secrecy</i>: si mañana roban un equipo, las conversaciones
 *       pasadas siguen protegidas).</li>
 *   <li>Ambos envían su clave pública, precedida de un identificador de protocolo.</li>
 *   <li>Cada uno calcula el secreto compartido de 32 bytes con su clave privada y la
 *       clave pública del otro. Ambos obtienen el mismo valor sin haberlo transmitido.</li>
 *   <li>El secreto se pasa por HKDF para obtener <b>dos claves de 256 bits</b>, una por
 *       dirección (cliente→servidor y servidor→cliente). Así nunca se cifra con la misma
 *       clave y el mismo nonce en ambos sentidos, y un atacante no puede devolverle a
 *       alguien sus propios mensajes.</li>
 *   <li>Se calcula una "huella" (hash de ambas claves públicas) que los usuarios pueden
 *       comparar de viva voz para detectar un ataque de intermediario (MITM).</li>
 * </ol>
 */
public final class IntercambioClaves {

    /** Identificador de protocolo; si el otro extremo no lo envía, se aborta. */
    private static final byte[] PROTOCOLO = "CHAT-CIFRADO/1 X25519".getBytes(StandardCharsets.US_ASCII);

    private static final String ALGORITMO = "X25519";

    /** Resultado de la negociación. */
    public record ClavesSesion(
            SecretKey claveEnvio,
            SecretKey claveRecepcion,
            String huella,
            byte[] clavePublicaPropia,
            byte[] clavePublicaRemota) {
    }

    private IntercambioClaves() {
    }

    /**
     * Ejecuta el intercambio completo sobre la conexión ya establecida.
     *
     * @param esServidor indica el rol, necesario para saber qué clave derivada usar para
     *                   enviar y cuál para recibir
     */
    public static ClavesSesion negociar(DataInputStream entrada, DataOutputStream salida, boolean esServidor)
            throws IOException, GeneralSecurityException {

        // 1. Par de claves efímero.
        KeyPairGenerator generador = KeyPairGenerator.getInstance(ALGORITMO);
        KeyPair par = generador.generateKeyPair();
        byte[] publicaPropia = par.getPublic().getEncoded(); // formato X.509 (SubjectPublicKeyInfo)

        // 2. Enviar identificador + clave pública; recibir los del otro extremo.
        Tramas.escribir(salida, PROTOCOLO);
        Tramas.escribir(salida, publicaPropia);

        byte[] protocoloRemoto = Tramas.leer(entrada);
        if (!Arrays.equals(PROTOCOLO, protocoloRemoto)) {
            throw new ProtocolException("El otro extremo no habla el mismo protocolo");
        }
        byte[] publicaRemota = Tramas.leer(entrada);
        PublicKey clavePublicaRemota = KeyFactory.getInstance(ALGORITMO)
                .generatePublic(new X509EncodedKeySpec(publicaRemota));

        // 3. Acuerdo de claves: secreto compartido de 32 bytes.
        KeyAgreement acuerdo = KeyAgreement.getInstance(ALGORITMO);
        acuerdo.init(par.getPrivate());
        acuerdo.doPhase(clavePublicaRemota, true);
        byte[] secreto = acuerdo.generateSecret();
        if (esTodoCeros(secreto)) {
            // Ocurre si el otro envía un punto de orden bajo: el "secreto" sería predecible.
            throw new GeneralSecurityException("Clave pública remota inválida (secreto nulo)");
        }

        // 4. Derivación. La "transcripción" ordena las claves como cliente|servidor para
        //    que ambos extremos calculen exactamente los mismos bytes.
        byte[] publicaCliente = esServidor ? publicaRemota : publicaPropia;
        byte[] publicaServidor = esServidor ? publicaPropia : publicaRemota;
        byte[] transcripcion = sha256(PROTOCOLO, publicaCliente, publicaServidor);

        byte[] prk = Hkdf.extraer(transcripcion, secreto);
        byte[] claveClienteAServidor = Hkdf.expandir(prk, etiqueta("clave cliente->servidor"), 32);
        byte[] claveServidorACliente = Hkdf.expandir(prk, etiqueta("clave servidor->cliente"), 32);
        Arrays.fill(secreto, (byte) 0);
        Arrays.fill(prk, (byte) 0);

        SecretKey c2s = new SecretKeySpec(claveClienteAServidor, "AES");
        SecretKey s2c = new SecretKeySpec(claveServidorACliente, "AES");

        // 5. Huella de verificación (no secreta): primeros 8 bytes del hash de la transcripción.
        String huella = formatearHuella(Arrays.copyOf(transcripcion, 8));

        return esServidor
                ? new ClavesSesion(s2c, c2s, huella, publicaPropia, publicaRemota)
                : new ClavesSesion(c2s, s2c, huella, publicaPropia, publicaRemota);
    }

    private static byte[] etiqueta(String texto) {
        return ("chat-cifrado v1 " + texto).getBytes(StandardCharsets.US_ASCII);
    }

    static byte[] sha256(byte[]... partes) throws GeneralSecurityException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        for (byte[] parte : partes) {
            md.update(parte);
        }
        return md.digest();
    }

    private static boolean esTodoCeros(byte[] datos) {
        int acumulado = 0;
        for (byte b : datos) {
            acumulado |= b;
        }
        return acumulado == 0;
    }

    /** Convierte bytes en "ABCD-EF01-2345-6789", fácil de leer en voz alta. */
    static String formatearHuella(byte[] bytes) {
        String hex = HexFormat.of().withUpperCase().formatHex(bytes);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < hex.length(); i += 4) {
            if (i > 0) {
                sb.append('-');
            }
            sb.append(hex, i, i + 4);
        }
        return sb.toString();
    }
}
