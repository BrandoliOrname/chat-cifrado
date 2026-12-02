package chat;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.ProtocolException;

/**
 * Empaquetado de mensajes sobre TCP.
 *
 * <p>TCP entrega un flujo continuo de bytes, no mensajes. Para saber dónde termina
 * cada mensaje, todo lo que se envía va precedido de su longitud (4 bytes, big-endian):
 *
 * <pre>
 *   +----------------+---------------------------+
 *   | longitud (int) | contenido (longitud bytes) |
 *   +----------------+---------------------------+
 * </pre>
 *
 * Se impone un tamaño máximo para que un par malicioso no pueda forzarnos a reservar
 * gigabytes de memoria enviando una longitud enorme.
 */
public final class Tramas {

    /** Tamaño máximo aceptado para una trama (64 KiB es de sobra para un mensaje de chat). */
    public static final int TAMANO_MAXIMO = 64 * 1024;

    private Tramas() {
    }

    public static void escribir(DataOutputStream salida, byte[] contenido) throws IOException {
        if (contenido.length > TAMANO_MAXIMO) {
            throw new ProtocolException("Trama demasiado grande: " + contenido.length + " bytes");
        }
        salida.writeInt(contenido.length);
        salida.write(contenido);
        salida.flush();
    }

    public static byte[] leer(DataInputStream entrada) throws IOException {
        int largo = entrada.readInt();
        if (largo < 0 || largo > TAMANO_MAXIMO) {
            throw new ProtocolException("Longitud de trama inválida: " + largo);
        }
        byte[] contenido = new byte[largo];
        entrada.readFully(contenido);
        return contenido;
    }
}
