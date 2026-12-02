package chat;

import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Implementación de HKDF (HMAC-based Key Derivation Function) según la RFC 5869,
 * usando HMAC-SHA256.
 *
 * <p>El secreto que produce Diffie-Hellman no debe usarse directamente como clave:
 * sus bits no están distribuidos uniformemente. HKDF lo "ajusta" en dos pasos:
 * <ol>
 *   <li><b>Extract</b>: concentra la entropía del secreto en una clave pseudoaleatoria
 *       (PRK) de 256 bits.</li>
 *   <li><b>Expand</b>: a partir de la PRK genera tantas claves independientes como se
 *       necesiten, diferenciadas por una etiqueta ("info").</li>
 * </ol>
 *
 * <p>Java 21 no incluye HKDF en su API estándar (llega en Java 24 con {@code javax.crypto.KDF}),
 * por eso se implementa aquí sobre {@link Mac}, que sí forma parte de la JCA.
 */
public final class Hkdf {

    private static final String HMAC = "HmacSHA256";
    private static final int LARGO_HASH = 32; // bytes de salida de SHA-256

    private Hkdf() {
    }

    /**
     * Paso Extract: PRK = HMAC-SHA256(sal, ikm).
     *
     * @param sal valor no secreto que aleatoriza la extracción (puede ser vacío)
     * @param ikm material de clave de entrada (el secreto compartido de DH)
     * @return clave pseudoaleatoria de 32 bytes
     */
    public static byte[] extraer(byte[] sal, byte[] ikm) throws GeneralSecurityException {
        // La RFC indica que una sal vacía equivale a 32 bytes en cero.
        byte[] salEfectiva = (sal == null || sal.length == 0) ? new byte[LARGO_HASH] : sal;
        Mac mac = Mac.getInstance(HMAC);
        mac.init(new SecretKeySpec(salEfectiva, HMAC));
        return mac.doFinal(ikm);
    }

    /**
     * Paso Expand: T(1) = HMAC(PRK, info | 0x01), T(i) = HMAC(PRK, T(i-1) | info | i).
     *
     * @param prk   clave pseudoaleatoria producida por {@link #extraer}
     * @param info  etiqueta de contexto que diferencia las claves derivadas
     * @param largo número de bytes deseados (máximo 255 * 32)
     */
    public static byte[] expandir(byte[] prk, byte[] info, int largo) throws GeneralSecurityException {
        if (largo <= 0 || largo > 255 * LARGO_HASH) {
            throw new IllegalArgumentException("Largo inválido para HKDF: " + largo);
        }
        Mac mac = Mac.getInstance(HMAC);
        mac.init(new SecretKeySpec(prk, HMAC));

        ByteArrayOutputStream salida = new ByteArrayOutputStream(largo);
        byte[] anterior = new byte[0];
        for (int i = 1; salida.size() < largo; i++) {
            mac.update(anterior);
            mac.update(info);
            mac.update((byte) i);
            anterior = mac.doFinal();
            salida.write(anterior, 0, Math.min(anterior.length, largo - salida.size()));
        }
        return salida.toByteArray();
    }
}
