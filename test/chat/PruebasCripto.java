package chat;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.concurrent.CompletableFuture;
import javax.crypto.AEADBadTagException;

/**
 * Pruebas automáticas de los componentes criptográficos, sin dependencias externas.
 * Ejecutar con {@code probar.bat} o {@code ./probar.sh}.
 */
public final class PruebasCripto {

    private static int fallos = 0;

    public static void main(String[] args) throws Exception {
        probar("HKDF coincide con el vector de prueba 1 de la RFC 5869", PruebasCripto::hkdfRfc5869);
        probar("Ambos extremos derivan las mismas claves X25519 + HKDF", PruebasCripto::negociacionSimetrica);
        probar("Un mensaje cifrado se descifra igual (con tildes y emojis)", PruebasCripto::idaYVuelta);
        probar("Un bit alterado en el texto cifrado es detectado", PruebasCripto::deteccionAlteracion);
        probar("Un mensaje repetido (replay) es rechazado", PruebasCripto::deteccionRepeticion);
        probar("El mismo texto produce cifrados distintos", PruebasCripto::cifradosDistintos);

        System.out.println();
        if (fallos == 0) {
            System.out.println("Todas las pruebas pasaron.");
        } else {
            System.out.println(fallos + " prueba(s) fallaron.");
            System.exit(1);
        }
    }

    // ---------------------------------------------------------------- pruebas

    private static void hkdfRfc5869() throws Exception {
        HexFormat h = HexFormat.of();
        byte[] ikm = h.parseHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        byte[] sal = h.parseHex("000102030405060708090a0b0c");
        byte[] info = h.parseHex("f0f1f2f3f4f5f6f7f8f9");
        byte[] prk = Hkdf.extraer(sal, ikm);
        verificar(h.formatHex(prk).equals("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"), "PRK");
        byte[] okm = Hkdf.expandir(prk, info, 42);
        verificar(h.formatHex(okm).equals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                + "34007208d5b887185865"), "OKM");
    }

    private static void negociacionSimetrica() throws Exception {
        Par p = Par.crear();
        verificar(Arrays.equals(p.cliente.claveEnvio().getEncoded(), p.servidor.claveRecepcion().getEncoded()),
                "clave cliente->servidor");
        verificar(Arrays.equals(p.servidor.claveEnvio().getEncoded(), p.cliente.claveRecepcion().getEncoded()),
                "clave servidor->cliente");
        verificar(!Arrays.equals(p.cliente.claveEnvio().getEncoded(), p.cliente.claveRecepcion().getEncoded()),
                "las dos direcciones deben usar claves distintas");
        verificar(p.cliente.claveEnvio().getEncoded().length == 32, "la clave debe ser de 256 bits");
        verificar(p.cliente.huella().equals(p.servidor.huella()), "huella");
    }

    private static void idaYVuelta() throws Exception {
        Tubo t = new Tubo();
        Par p = Par.crear();
        CanalCifrado emisor = new CanalCifrado(null, t.salida, p.cliente.claveEnvio(), p.cliente.claveRecepcion());
        CanalCifrado receptor = new CanalCifrado(t.entrada, null, p.servidor.claveEnvio(), p.servidor.claveRecepcion());
        String texto = "Hola, ¿cómo estás? Ñandú 🔐";
        emisor.enviar(CanalCifrado.Tipo.TEXTO, texto);
        CanalCifrado.Mensaje m = receptor.recibir();
        verificar(m.tipo() == CanalCifrado.Tipo.TEXTO && m.texto().equals(texto), "texto recibido: " + m.texto());
    }

    private static void deteccionAlteracion() throws Exception {
        Par p = Par.crear();
        Tubo captura = new Tubo();
        new CanalCifrado(null, captura.salida, p.cliente.claveEnvio(), p.cliente.claveRecepcion())
                .enviar(CanalCifrado.Tipo.TEXTO, "transferir $100");
        byte[] trama = Tramas.leer(captura.entrada);
        trama[trama.length - 20] ^= 0x01; // un atacante cambia un solo bit

        Tubo reenvio = new Tubo();
        Tramas.escribir(reenvio.salida, trama);
        CanalCifrado receptor = new CanalCifrado(reenvio.entrada, null,
                p.servidor.claveEnvio(), p.servidor.claveRecepcion());
        esperarExcepcion(AEADBadTagException.class, receptor::recibir);
    }

    private static void deteccionRepeticion() throws Exception {
        Par p = Par.crear();
        Tubo captura = new Tubo();
        new CanalCifrado(null, captura.salida, p.cliente.claveEnvio(), p.cliente.claveRecepcion())
                .enviar(CanalCifrado.Tipo.TEXTO, "sí, acepto");
        byte[] trama = Tramas.leer(captura.entrada);

        Tubo reenvio = new Tubo();
        Tramas.escribir(reenvio.salida, trama);
        Tramas.escribir(reenvio.salida, trama); // el atacante lo envía dos veces
        CanalCifrado receptor = new CanalCifrado(reenvio.entrada, null,
                p.servidor.claveEnvio(), p.servidor.claveRecepcion());
        receptor.recibir(); // el original se acepta
        esperarExcepcion(GeneralSecurityException.class, receptor::recibir);
    }

    private static void cifradosDistintos() throws Exception {
        Par p = Par.crear();
        Tubo t = new Tubo();
        CanalCifrado emisor = new CanalCifrado(null, t.salida, p.cliente.claveEnvio(), p.cliente.claveRecepcion());
        byte[] a = emisor.enviar(CanalCifrado.Tipo.TEXTO, "hola");
        byte[] b = emisor.enviar(CanalCifrado.Tipo.TEXTO, "hola");
        verificar(!Arrays.equals(Arrays.copyOfRange(a, 8, a.length), Arrays.copyOfRange(b, 8, b.length)),
                "dos cifrados del mismo texto no deben coincidir");
    }

    // ---------------------------------------------------------------- utilidades

    /** Dos extremos que negocian claves entre sí por tuberías en memoria. */
    private record Par(IntercambioClaves.ClavesSesion cliente, IntercambioClaves.ClavesSesion servidor) {
        static Par crear() throws Exception {
            Tubo aServidor = new Tubo();
            Tubo aCliente = new Tubo();
            CompletableFuture<IntercambioClaves.ClavesSesion> servidor = CompletableFuture.supplyAsync(() -> {
                try {
                    return IntercambioClaves.negociar(aServidor.entrada, aCliente.salida, true);
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            });
            IntercambioClaves.ClavesSesion cliente = IntercambioClaves.negociar(aCliente.entrada, aServidor.salida, false);
            return new Par(cliente, servidor.get());
        }
    }

    /** Tubería en memoria que simula una conexión de red en un solo sentido. */
    private static final class Tubo {
        final DataInputStream entrada;
        final DataOutputStream salida;

        Tubo() throws IOException {
            PipedInputStream in = new PipedInputStream(1 << 16);
            entrada = new DataInputStream(in);
            salida = new DataOutputStream(new PipedOutputStream(in));
        }
    }

    private interface Accion {
        void ejecutar() throws Exception;
    }

    private static void probar(String nombre, Accion prueba) {
        try {
            prueba.ejecutar();
            System.out.println("[OK]    " + nombre);
        } catch (Throwable e) {
            fallos++;
            System.out.println("[FALLO] " + nombre + " -> " + e);
        }
    }

    private static void verificar(boolean condicion, String descripcion) {
        if (!condicion) {
            throw new AssertionError(descripcion);
        }
    }

    private static void esperarExcepcion(Class<? extends Throwable> tipo, Accion accion) {
        try {
            accion.ejecutar();
        } catch (Throwable e) {
            if (tipo.isInstance(e)) {
                return;
            }
            throw new AssertionError("se esperaba " + tipo.getSimpleName() + " pero ocurrió " + e);
        }
        throw new AssertionError("se esperaba " + tipo.getSimpleName() + " y no ocurrió");
    }
}
