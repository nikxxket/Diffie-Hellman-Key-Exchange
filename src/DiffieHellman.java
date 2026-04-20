import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.DHParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

public class DiffieHellman {

    public static void main(String[] args) throws Exception {

        // 1. Генерация общих параметров Диффи-Хеллмана (p, g)
        // Для простоты используем 1024 бита
        AlgorithmParameterGenerator paramGen = AlgorithmParameterGenerator.getInstance("DH");
        paramGen.init(1024);
        AlgorithmParameters params = paramGen.generateParameters();
        DHParameterSpec dhSpec = params.getParameterSpec(DHParameterSpec.class);

        System.out.println("=== Общие параметры DH ===");
        System.out.println("p (простое число): " + dhSpec.getP());
        System.out.println("g (основание): " + dhSpec.getG());

        // 2. Алиса генерирует свою пару ключей
        KeyPairGenerator aliceKpg = KeyPairGenerator.getInstance("DH");
        aliceKpg.initialize(dhSpec);
        KeyPair aliceKeyPair = aliceKpg.generateKeyPair();
        System.out.println("\nАлиса сгенерировала пару ключей DH.");

        // 3. Боб генерирует свою пару ключей
        KeyPairGenerator bobKpg = KeyPairGenerator.getInstance("DH");
        bobKpg.initialize(dhSpec);
        KeyPair bobKeyPair = bobKpg.generateKeyPair();
        System.out.println("Боб сгенерировал пару ключей DH.");

        // 4. Обмен открытыми ключами (передаются по открытому каналу в кодированном виде)
        // Алиса получает открытый ключ Боба
        byte[] bobPubKeyEncoded = bobKeyPair.getPublic().getEncoded();
        KeyFactory keyFactory = KeyFactory.getInstance("DH");
        X509EncodedKeySpec x509KeySpec = new X509EncodedKeySpec(bobPubKeyEncoded);
        PublicKey bobPubKey = keyFactory.generatePublic(x509KeySpec);

        // Боб получает открытый ключ Алисы
        byte[] alicePubKeyEncoded = aliceKeyPair.getPublic().getEncoded();
        x509KeySpec = new X509EncodedKeySpec(alicePubKeyEncoded);
        PublicKey alicePubKey = keyFactory.generatePublic(x509KeySpec);

        System.out.println("\nОбмен открытыми ключами выполнен (использована кодировка X.509).");

        // 5. Выработка общего секретного ключа (Алиса)
        KeyAgreement aliceKeyAgree = KeyAgreement.getInstance("DH");
        aliceKeyAgree.init(aliceKeyPair.getPrivate());
        aliceKeyAgree.doPhase(bobPubKey, true);
        byte[] aliceSharedSecret = aliceKeyAgree.generateSecret();
        System.out.println("Алиса вычислила общий секрет: " + bytesToHex(aliceSharedSecret, 16) + "...");

        // 6. Выработка общего секретного ключа (Боб)
        KeyAgreement bobKeyAgree = KeyAgreement.getInstance("DH");
        bobKeyAgree.init(bobKeyPair.getPrivate());
        bobKeyAgree.doPhase(alicePubKey, true);
        byte[] bobSharedSecret = bobKeyAgree.generateSecret();
        System.out.println("Боб вычислил общий секрет: " + bytesToHex(bobSharedSecret, 16) + "...");

        // Проверка, что секреты совпадают
        System.out.println("Секреты совпадают? " + MessageDigest.isEqual(aliceSharedSecret, bobSharedSecret));

        // 7. Создание ключа AES из общего секрета (первые 16 байт для AES-128)
        SecretKeySpec aesKey = new SecretKeySpec(aliceSharedSecret, 0, 16, "AES");
        System.out.println("\nСоздан симметричный ключ AES-128 из общего секрета.");

        // 8. Обмен зашифрованными сообщениями между Алисой и Бобом
        // Инициализация шифра AES
        Cipher aesCipher = Cipher.getInstance("AES/ECB/PKCS5Padding"); // ECB только для примера, в реальности лучше CBC/GCM

        // Сообщение от Алисы к Бобу
        String aliceMessage = "Привет, Боб! Это секретное сообщение от Алисы.";
        System.out.println("\nАлиса отправляет: " + aliceMessage);

        aesCipher.init(Cipher.ENCRYPT_MODE, aesKey);
        byte[] encrypted = aesCipher.doFinal(aliceMessage.getBytes("UTF-8"));
        System.out.println("Зашифрованное сообщение (Base64): " + Base64.getEncoder().encodeToString(encrypted));

        // Боб расшифровывает
        aesCipher.init(Cipher.DECRYPT_MODE, aesKey);
        byte[] decrypted = aesCipher.doFinal(encrypted);
        String bobReceived = new String(decrypted, "UTF-8");
        System.out.println("Боб расшифровал: " + bobReceived);

        // Ответ от Боба к Алисе
        String bobMessage = "Алиса, сообщение получено. Секретный ответ от Боба.";
        System.out.println("\nБоб отправляет: " + bobMessage);

        aesCipher.init(Cipher.ENCRYPT_MODE, aesKey);
        encrypted = aesCipher.doFinal(bobMessage.getBytes("UTF-8"));
        System.out.println("Зашифрованное сообщение (Base64): " + Base64.getEncoder().encodeToString(encrypted));

        // Алиса расшифровывает
        aesCipher.init(Cipher.DECRYPT_MODE, aesKey);
        decrypted = aesCipher.doFinal(encrypted);
        String aliceReceived = new String(decrypted, "UTF-8");
        System.out.println("Алиса расшифровала: " + aliceReceived);
    }

    private static String bytesToHex(byte[] bytes, int maxLength) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(bytes.length, maxLength); i++) {
            sb.append(String.format("%02X", bytes[i]));
        }
        return sb.toString();
    }
}