package chat;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.ProtocolException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Canal de comunicación cifrado con AES-256 en modo GCM.
 *
 * <h2>Por qué AES-GCM</h2>
 * GCM es un modo de cifrado <i>autenticado</i>: además de ocultar el contenido, agrega
 * una etiqueta de 128 bits que permite detectar cualquier modificación del mensaje
 * en tránsito. Con un modo sin autenticación (CBC, CTR) un atacante podría alterar
 * bits del texto cifrado sin ser detectado.
 *
 * <h2>Formato de cada mensaje cifrado</h2>
 * <pre>
 *   +----------------------+-------------------------------------+
 *   | contador (8 bytes)   | AES-GCM( tipo | texto UTF-8 ) + tag |
 *   +----------------------+-------------------------------------+
 * </pre>
 * El nonce (IV) de 12 bytes es {@code 0x00000000 || contador}. Como cada dirección tiene
 * su propia clave y el contador solo crece, un mismo par (clave, nonce) jamás se repite,
 * que es el requisito crítico de seguridad de GCM.
 *
 * <p>El receptor exige que el contador sea exactamente el siguiente esperado; así se
 * rechazan mensajes repetidos (ataque de repetición), reordenados o eliminados.
 * El contador viaja en claro pero también se pasa como dato autenticado (AAD),
 * de modo que no puede manipularse.
 */
public final class CanalCifrado {

    /** Tipos de mensaje que viajan dentro del contenido cifrado. */
    public enum Tipo {
        NOMBRE((byte) 1), TEXTO((byte) 2), SALIR((byte) 3);

        final byte codigo;

        Tipo(byte codigo) {
            this.codigo = codigo;
        }

        static Tipo desde(byte codigo) throws ProtocolException {
            for (Tipo t : values()) {
                if (t.codigo == codigo) {
                    return t;
                }
            }
            throw new ProtocolException("Tipo de mensaje desconocido: " + codigo);
        }
    }

    /** Mensaje ya descifrado. {@code cifrado} conserva los bytes originales para el modo detalle. */
    public record Mensaje(Tipo tipo, String texto, long contador, byte[] cifrado) {
    }

    private static final String TRANSFORMACION = "AES/GCM/NoPadding";
    private static final int BITS_ETIQUETA = 128;
    private static final int BYTES_NONCE = 12;

    private final DataInputStream entrada;
    private final DataOutputStream salida;
    private final SecretKey claveEnvio;
    private final SecretKey claveRecepcion;

    private long contadorEnvio = 0;
    private long contadorRecepcion = 0;

    public CanalCifrado(DataInputStream entrada, DataOutputStream salida,
                        SecretKey claveEnvio, SecretKey claveRecepcion) {
        this.entrada = entrada;
        this.salida = salida;
        this.claveEnvio = claveEnvio;
        this.claveRecepcion = claveRecepcion;
    }

    /**
     * Cifra y envía un mensaje. Sincronizado porque el hilo principal (teclado) y el
     * de recepción (al responder un SALIR) podrían escribir a la vez.
     *
     * @return los bytes cifrados enviados (para mostrarlos en modo detalle)
     */
    public synchronized byte[] enviar(Tipo tipo, String texto) throws IOException, GeneralSecurityException {
        if (contadorEnvio == Long.MAX_VALUE) {
            throw new GeneralSecurityException("Se agotaron los nonces; reinicie la sesión");
        }
        long contador = ++contadorEnvio;

        byte[] textoBytes = texto.getBytes(StandardCharsets.UTF_8);
        byte[] plano = new byte[1 + textoBytes.length];
        plano[0] = tipo.codigo;
        System.arraycopy(textoBytes, 0, plano, 1, textoBytes.length);

        byte[] cabecera = ByteBuffer.allocate(8).putLong(contador).array();
        Cipher aes = Cipher.getInstance(TRANSFORMACION);
        aes.init(Cipher.ENCRYPT_MODE, claveEnvio, new GCMParameterSpec(BITS_ETIQUETA, nonce(contador)));
        aes.updateAAD(cabecera);
        byte[] cifrado = aes.doFinal(plano);
        Arrays.fill(plano, (byte) 0);

        byte[] trama = ByteBuffer.allocate(8 + cifrado.length).put(cabecera).put(cifrado).array();
        Tramas.escribir(salida, trama);
        return trama;
    }

    /**
     * Recibe y descifra el siguiente mensaje. Lanza excepción si fue alterado,
     * repetido o llega fuera de orden.
     */
    public Mensaje recibir() throws IOException, GeneralSecurityException {
        byte[] trama = Tramas.leer(entrada);
        if (trama.length < 8 + BITS_ETIQUETA / 8 + 1) {
            throw new ProtocolException("Mensaje cifrado demasiado corto");
        }
        ByteBuffer buffer = ByteBuffer.wrap(trama);
        long contador = buffer.getLong();
        if (contador != contadorRecepcion + 1) {
            throw new GeneralSecurityException("Contador inesperado (" + contador + ", se esperaba "
                    + (contadorRecepcion + 1) + "): posible repetición o pérdida de mensajes");
        }

        Cipher aes = Cipher.getInstance(TRANSFORMACION);
        aes.init(Cipher.DECRYPT_MODE, claveRecepcion, new GCMParameterSpec(BITS_ETIQUETA, nonce(contador)));
        aes.updateAAD(trama, 0, 8);
        byte[] plano;
        try {
            plano = aes.doFinal(trama, 8, trama.length - 8);
        } catch (AEADBadTagException e) {
            throw new AEADBadTagException("La etiqueta de autenticación no coincide: el mensaje fue alterado");
        }
        contadorRecepcion = contador;

        Tipo tipo = Tipo.desde(plano[0]);
        String texto = new String(plano, 1, plano.length - 1, StandardCharsets.UTF_8);
        return new Mensaje(tipo, texto, contador, trama);
    }

    private static byte[] nonce(long contador) {
        return ByteBuffer.allocate(BYTES_NONCE).putInt(0).putLong(contador).array();
    }
}
