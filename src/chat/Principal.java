package chat;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.Console;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.Inet4Address;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.Charset;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/**
 * Punto de entrada del chat cifrado.
 *
 * <pre>
 *   java -jar chat-cifrado.jar servidor [puerto] [--nombre X] [--detalle]
 *   java -jar chat-cifrado.jar cliente &lt;host&gt; [puerto] [--nombre X] [--detalle]
 * </pre>
 *
 * Las dos instancias son el mismo programa; la única diferencia es quién espera la
 * conexión (servidor) y quién la inicia (cliente). Una vez conectadas, ambas son pares
 * iguales en la conversación.
 */
public final class Principal {

    private static final int PUERTO_POR_DEFECTO = 5000;
    private static final int TIEMPO_NEGOCIACION_MS = 15_000;

    private Principal() {
    }

    public static void main(String[] args) {
        Opciones opciones;
        try {
            opciones = Opciones.leer(args);
        } catch (IllegalArgumentException e) {
            System.err.println("Error: " + e.getMessage());
            mostrarUso();
            System.exit(2);
            return;
        }

        BufferedReader teclado = new BufferedReader(new InputStreamReader(System.in, charsetConsola()));
        try {
            String nombre = opciones.nombre != null ? opciones.nombre : pedirNombre(teclado);
            try (Socket socket = opciones.esServidor ? esperarConexion(opciones.puerto) : conectar(opciones)) {
                ejecutar(socket, opciones, nombre, teclado);
            }
        } catch (IOException e) {
            System.err.println("Error de red: " + e.getMessage());
            System.exit(1);
        } catch (GeneralSecurityException e) {
            System.err.println("Error criptográfico: " + e.getMessage());
            System.exit(1);
        }
    }

    private static void ejecutar(Socket socket, Opciones opciones, String nombre, BufferedReader teclado)
            throws IOException, GeneralSecurityException {
        socket.setTcpNoDelay(true); // mensajes cortos: enviarlos sin esperar
        DataInputStream entrada = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
        DataOutputStream salida = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));

        System.out.println("Negociando clave con Diffie-Hellman de curva elíptica (X25519)...");
        socket.setSoTimeout(TIEMPO_NEGOCIACION_MS);
        IntercambioClaves.ClavesSesion claves = IntercambioClaves.negociar(entrada, salida, opciones.esServidor);

        CanalCifrado canal = new CanalCifrado(entrada, salida, claves.claveEnvio(), claves.claveRecepcion());
        SesionChat sesion = new SesionChat(socket, canal, nombre, claves.huella(), opciones.detalle);

        System.out.println("Clave AES-256 negociada.");
        System.out.println("Huella de la sesión: " + claves.huella());
        System.out.println("  Compárela con su compañero por otro medio (llamada, en persona).");
        System.out.println("  Si no coincide, alguien está interceptando la conexión.");
        if (opciones.detalle) {
            mostrarDetalle(claves);
        }

        // El límite de tiempo sigue activo durante la presentación; SesionChat lo quita después.
        sesion.ejecutar(teclado);
    }

    private static void mostrarDetalle(IntercambioClaves.ClavesSesion claves) {
        HexFormat hex = HexFormat.of();
        System.out.println();
        System.out.println("[detalle] Clave pública propia  (X.509): " + hex.formatHex(claves.clavePublicaPropia()));
        System.out.println("[detalle] Clave pública remota (X.509): " + hex.formatHex(claves.clavePublicaRemota()));
        // Mostrar claves secretas solo tiene sentido en una demostración académica.
        System.out.println("[detalle] Clave AES de envío     : " + hex.formatHex(claves.claveEnvio().getEncoded()));
        System.out.println("[detalle] Clave AES de recepción : " + hex.formatHex(claves.claveRecepcion().getEncoded()));
        System.out.println("[detalle] (las claves solo se muestran con --detalle, para la demostración)");
    }

    private static Socket esperarConexion(int puerto) throws IOException {
        try (ServerSocket servidor = new ServerSocket()) {
            servidor.setReuseAddress(true);
            servidor.bind(new InetSocketAddress(puerto));
            System.out.println("Esperando conexión en el puerto " + puerto + "...");
            List<String> ips = direccionesLocales();
            if (!ips.isEmpty()) {
                System.out.println("Su compañero debe conectarse a: " + String.join("  o  ", ips));
            }
            Socket socket = servidor.accept(); // solo se acepta un interlocutor
            System.out.println("Conexión recibida desde " + socket.getInetAddress().getHostAddress());
            return socket;
        }
    }

    private static Socket conectar(Opciones opciones) throws IOException {
        System.out.println("Conectando a " + opciones.host + ":" + opciones.puerto + "...");
        Socket socket = new Socket();
        socket.connect(new InetSocketAddress(opciones.host, opciones.puerto), TIEMPO_NEGOCIACION_MS);
        System.out.println("Conectado.");
        return socket;
    }

    private static String pedirNombre(BufferedReader teclado) throws IOException {
        while (true) {
            System.out.print("Su nombre en el chat: ");
            System.out.flush();
            String linea = teclado.readLine();
            if (linea == null) {
                throw new IOException("Entrada cerrada");
            }
            linea = linea.strip();
            if (!linea.isEmpty() && linea.length() <= 32) {
                return linea;
            }
            System.out.println("Escriba un nombre de 1 a 32 caracteres.");
        }
    }

    /** IPv4 de las interfaces activas, para indicarle al compañero a dónde conectarse. */
    private static List<String> direccionesLocales() {
        List<String> ips = new ArrayList<>();
        try {
            for (NetworkInterface ni : NetworkInterface.networkInterfaces().toList()) {
                if (!ni.isUp() || ni.isLoopback() || ni.isVirtual()) {
                    continue;
                }
                ni.inetAddresses()
                        .filter(a -> a instanceof Inet4Address)
                        .forEach(a -> ips.add(a.getHostAddress()));
            }
        } catch (SocketException ignorada) {
            // Solo es información de ayuda.
        }
        return ips;
    }

    /** Juego de caracteres con el que la consola entrega lo que se teclea (tildes, ñ). */
    private static Charset charsetConsola() {
        String propiedad = System.getProperty("stdin.encoding");
        if (propiedad != null && Charset.isSupported(propiedad)) {
            return Charset.forName(propiedad);
        }
        Console consola = System.console();
        return consola != null ? consola.charset() : Charset.defaultCharset();
    }

    private static void mostrarUso() {
        System.err.println("""
                Uso:
                  java -jar chat-cifrado.jar servidor [puerto] [--nombre X] [--detalle]
                  java -jar chat-cifrado.jar cliente <host> [puerto] [--nombre X] [--detalle]

                  puerto     puerto TCP (por defecto %d)
                  --nombre   nombre a mostrar (si se omite, se pregunta)
                  --detalle  muestra claves públicas, claves derivadas y mensajes cifrados
                """.formatted(PUERTO_POR_DEFECTO));
    }

    /** Argumentos de la línea de comandos ya validados. */
    private static final class Opciones {
        boolean esServidor;
        String host;
        int puerto = PUERTO_POR_DEFECTO;
        String nombre;
        boolean detalle;

        static Opciones leer(String[] args) {
            List<String> posicionales = new ArrayList<>();
            Opciones o = new Opciones();
            for (int i = 0; i < args.length; i++) {
                switch (args[i]) {
                    case "--detalle" -> o.detalle = true;
                    case "--nombre" -> {
                        if (i + 1 >= args.length) {
                            throw new IllegalArgumentException("--nombre requiere un valor");
                        }
                        o.nombre = args[++i].strip();
                        if (o.nombre.isEmpty() || o.nombre.length() > 32) {
                            throw new IllegalArgumentException("el nombre debe tener de 1 a 32 caracteres");
                        }
                    }
                    default -> posicionales.add(args[i]);
                }
            }
            if (posicionales.isEmpty()) {
                throw new IllegalArgumentException("indique 'servidor' o 'cliente'");
            }
            String modo = posicionales.get(0).toLowerCase();
            int indicePuerto;
            switch (modo) {
                case "servidor" -> {
                    o.esServidor = true;
                    indicePuerto = 1;
                }
                case "cliente" -> {
                    if (posicionales.size() < 2) {
                        throw new IllegalArgumentException("el cliente necesita la dirección del servidor");
                    }
                    o.host = posicionales.get(1);
                    indicePuerto = 2;
                }
                default -> throw new IllegalArgumentException("modo desconocido: " + modo);
            }
            if (posicionales.size() > indicePuerto + 1) {
                throw new IllegalArgumentException("demasiados argumentos");
            }
            if (posicionales.size() == indicePuerto + 1) {
                try {
                    o.puerto = Integer.parseInt(posicionales.get(indicePuerto));
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("puerto inválido: " + posicionales.get(indicePuerto));
                }
                if (o.puerto < 1 || o.puerto > 65535) {
                    throw new IllegalArgumentException("el puerto debe estar entre 1 y 65535");
                }
            }
            return o;
        }
    }
}
