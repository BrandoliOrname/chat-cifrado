package chat;

import java.io.BufferedReader;
import java.io.IOException;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.HexFormat;

/**
 * Conversación interactiva sobre un {@link CanalCifrado} ya establecido.
 *
 * <p>Usa dos hilos: el principal lee del teclado y envía; un hilo secundario espera
 * mensajes del otro extremo y los muestra en cuanto llegan. Así se puede recibir
 * mientras se escribe.
 */
public final class SesionChat {

    private static final DateTimeFormatter HORA = DateTimeFormatter.ofPattern("HH:mm");
    private static final int MAX_CARACTERES = 4000;

    private final Socket socket;
    private final CanalCifrado canal;
    private final String nombrePropio;
    private final String huella;
    private final boolean detalle;
    private volatile boolean cerrando = false;
    private String nombreRemoto = "?";

    public SesionChat(Socket socket, CanalCifrado canal, String nombrePropio, String huella, boolean detalle) {
        this.socket = socket;
        this.canal = canal;
        this.nombrePropio = nombrePropio;
        this.huella = huella;
        this.detalle = detalle;
    }

    public void ejecutar(BufferedReader teclado) throws IOException, GeneralSecurityException {
        // Primer mensaje cifrado: presentarse. Si el otro calculó una clave distinta,
        // el descifrado falla aquí mismo y la sesión no arranca.
        canal.enviar(CanalCifrado.Tipo.NOMBRE, nombrePropio);
        CanalCifrado.Mensaje presentacion = canal.recibir();
        if (presentacion.tipo() != CanalCifrado.Tipo.NOMBRE) {
            throw new GeneralSecurityException("Se esperaba la presentación del otro extremo");
        }
        nombreRemoto = limpiar(presentacion.texto());
        socket.setSoTimeout(0); // sesión establecida: esperar mensajes sin límite de tiempo

        System.out.println();
        System.out.println("=== Conectado con " + nombreRemoto + ". La conversación está cifrada (AES-256-GCM). ===");
        System.out.println("Comandos: /huella  /ayuda  /salir");
        System.out.println();

        Thread receptor = new Thread(this::bucleRecepcion, "receptor");
        receptor.setDaemon(true);
        receptor.start();

        String linea;
        while (!cerrando && (linea = teclado.readLine()) != null) {
            linea = linea.strip();
            if (linea.isEmpty()) {
                continue;
            }
            switch (linea.toLowerCase()) {
                case "/salir" -> {
                    cerrar(true);
                    return;
                }
                case "/huella" -> System.out.println("  Huella de la sesión: " + huella
                        + " (debe coincidir con la que ve " + nombreRemoto + ")");
                case "/ayuda" -> System.out.println("""
                          /huella  muestra la huella para verificar que no hay intermediario
                          /salir   termina la conversación
                          Cualquier otro texto se envía cifrado.""");
                default -> enviarTexto(linea);
            }
        }
        cerrar(true); // fin de la entrada estándar (Ctrl+Z / Ctrl+D)
    }

    private void enviarTexto(String texto) {
        if (texto.length() > MAX_CARACTERES) {
            System.out.println("  (mensaje demasiado largo, máximo " + MAX_CARACTERES + " caracteres)");
            return;
        }
        try {
            byte[] cifrado = canal.enviar(CanalCifrado.Tipo.TEXTO, texto);
            if (detalle) {
                System.out.println("  [enviado cifrado, " + cifrado.length + " bytes] "
                        + HexFormat.of().formatHex(cifrado));
            }
        } catch (IOException | GeneralSecurityException e) {
            System.out.println("  No se pudo enviar: " + e.getMessage());
            cerrar(false);
        }
    }

    private void bucleRecepcion() {
        try {
            while (!cerrando) {
                CanalCifrado.Mensaje m = canal.recibir();
                switch (m.tipo()) {
                    case TEXTO -> {
                        if (detalle) {
                            System.out.println("  [recibido cifrado, contador " + m.contador() + "] "
                                    + HexFormat.of().formatHex(m.cifrado()));
                        }
                        System.out.println("[" + LocalTime.now().format(HORA) + "] "
                                + nombreRemoto + ": " + limpiar(m.texto()));
                    }
                    case SALIR -> {
                        System.out.println("*** " + nombreRemoto + " salió del chat. ***");
                        cerrar(false);
                    }
                    case NOMBRE -> throw new GeneralSecurityException("Presentación duplicada");
                }
            }
        } catch (IOException e) {
            if (!cerrando) {
                System.out.println("*** Conexión perdida: " + e.getMessage() + " ***");
            }
        } catch (GeneralSecurityException e) {
            // Mensaje alterado, repetido o fuera de orden: se corta la sesión.
            System.out.println("*** ALERTA DE SEGURIDAD: " + e.getMessage() + ". Se cierra la sesión. ***");
        } finally {
            if (!cerrando) {
                cerrar(false);
            }
            // El hilo principal está bloqueado leyendo el teclado; se termina el proceso.
            System.exit(0);
        }
    }

    private synchronized void cerrar(boolean avisar) {
        if (cerrando) {
            return;
        }
        cerrando = true;
        if (avisar) {
            try {
                canal.enviar(CanalCifrado.Tipo.SALIR, "");
            } catch (IOException | GeneralSecurityException ignorada) {
                // La conexión ya podía estar caída; no importa.
            }
        }
        try {
            socket.close();
        } catch (IOException ignorada) {
            // Nada que hacer.
        }
        System.out.println("Sesión cerrada.");
    }

    /** Elimina caracteres de control para que el otro extremo no pueda manipular la consola. */
    private static String limpiar(String texto) {
        StringBuilder sb = new StringBuilder(texto.length());
        texto.codePoints()
                .filter(c -> !Character.isISOControl(c))
                .forEach(sb::appendCodePoint);
        return sb.toString();
    }
}
