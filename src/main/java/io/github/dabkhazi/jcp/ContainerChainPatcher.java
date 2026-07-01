package io.github.dabkhazi.jcp;

import java.io.FileInputStream;
import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

import ru.CryptoPro.JCP.JCP;

public class ContainerChainPatcher {

    private static final Logger logger = System.getLogger(ContainerChainPatcher.class.getName()); 

    public static void main(String[] args) {
        if (args.length < 4) {
            logger.log(Level.INFO, "Использование: java ContainerChainPatcher <alias> <password> <user_cert_path> <ca_cert_path1> [ca_cert_path2...]");
            System.exit(1);
        }

        String alias = args[0];
        char[] password = args[1].toCharArray();
        String userCertPath = args[2];

        try {
            // Инициализируем провайдер JCP
            if (Security.getProvider(JCP.PROVIDER_NAME) == null) {
                Security.addProvider(new JCP());
            }

            // 1. Загружаем HDImageStore с диска
            KeyStore hdStore = KeyStore.getInstance("HDImageStore", "JCP");
            hdStore.load(null, null);

            // 2. Получаем закрытый ключ из контейнера
            PrivateKey privateKey = (PrivateKey) hdStore.getKey(alias, password);
            if (privateKey == null) {
                throw new IllegalStateException("Закрытый ключ не найден в контейнере: " + alias);
            }

            // 3. Формируем цепочку сертификатов
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            List<Certificate> chainList = new ArrayList<>();

            // Листовой сертификат (берем свежий из файла, чтобы обновить, если он просрочился в контейнере)
            try (FileInputStream fis = new FileInputStream(userCertPath)) {
                chainList.add(cf.generateCertificate(fis));
            }

            // Добавляем все промежуточные и корневые сертификаты из аргументов
            for (int i = 3; i < args.length; i++) {
                try (FileInputStream fis = new FileInputStream(args[i])) {
                    chainList.add(cf.generateCertificate(fis));
                }
            }
            Certificate[] fullChain = chainList.toArray(new Certificate[0]);

            // Получаем текущую цепочку, которая СЕЙЧАС записана в контейнере
            Certificate[] currentChain = hdStore.getCertificateChain(alias);

            boolean isChainIdentical = false;
            if (currentChain != null && currentChain.length == fullChain.length) {
                isChainIdentical = true;
                for (int i = 0; i < fullChain.length; i++) {
                    // Сравниваем сертификаты побайтово (по их закодированному представлению)
                    if (!java.util.Arrays.equals(currentChain[i].getEncoded(), fullChain[i].getEncoded())) {
                        isChainIdentical = false;
                        break;
                    }
                }
            }

            if (isChainIdentical) {
                logger.log(Level.INFO,"Точно такая же цепочка сертификатов уже записана в контейнере. Модификация не требуется.");
                System.exit(0);
            }

            // Проверяем листовой сертфикаты
            validateKeyPair(privateKey, (X509Certificate)chainList.get(0));

            // 4. Перезаписываем ключ с ПОЛНОЙ цепочкой в хранилище
            hdStore.setKeyEntry(alias, privateKey, password, fullChain);

            // 5. Физически сохраняем изменения в файлы header.key на диске
            hdStore.store(null, null);

            logger.log(Level.INFO, "УСПЕХ: Цепочка сертификатов успешно вшита в контейнер " + alias);

        } catch (Exception e) {
            logger.log(Level.ERROR,"ОШИБКА при модификации контейнера", e);
            System.exit(1);
        }
    }

    public static void validateKeyPair(PrivateKey privateKey, X509Certificate certificate) throws Exception {
        byte[] testData = "CryptoPro_Validation_Data".getBytes("UTF-8");

        // 1. Получаем точное имя алгоритма подписи из сертификата.
        String sigAlgName = certificate.getSigAlgName();

        // На всякий случай нормализуем имя для JCP, если Java вернула его по стандарту RFC
        if (sigAlgName.contains("GOST3410WithCryptoProHarvester")) {
            sigAlgName = "GOST34102012256";
        } else if (sigAlgName.toUpperCase().contains("2012-256")) {
            sigAlgName = "GOST34102012256";
        } else if (sigAlgName.toUpperCase().contains("2012-512")) {
            sigAlgName = "GOST34102012512";
        }

        logger.log(Level.DEBUG ,"Используем алгоритм подписи для проверки: " + sigAlgName);
        
        // 2. Инициализируем подпись через JCP
        Signature signer = Signature.getInstance(sigAlgName, "JCP");
        signer.initSign(privateKey);
        signer.update(testData);
        byte[] signature = signer.sign();

        // 3. Проверяем подпись открытым ключом из нового сертификата
        Signature verifier = Signature.getInstance(sigAlgName, "JCP");
        verifier.initVerify(certificate.getPublicKey());
        verifier.update(testData);

        if (!verifier.verify(signature)) {
            throw new IllegalArgumentException(
                "Критическая ошибка: Новый сертификат не соответствует закрытому ключу в контейнере!"
            );
        }
        logger.log(Level.INFO, "Проверка KeyPair успешна: сертификат математически соответствует закрытому ключу.");
    }    
}
