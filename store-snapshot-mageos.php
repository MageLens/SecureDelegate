<?php
/*
 * Copyright (c)  MageLens
 */

declare(strict_types=1);

final class SnapshotMageOsArtifacts
{
    // Installed PHP classes, namespaces and service models whose names match the data-file exclusions.
    private const RUNTIME_DIRECTORIES = [
        'vendor/aws/aws-sdk-php/src/Backup',
        'vendor/aws/aws-sdk-php/src/Credentials',
        'vendor/aws/aws-sdk-php/src/data/backup',
        'vendor/mage-os/framework/Backup',
        'vendor/mage-os/framework-message-queue/Config/Reader/Env',
        'vendor/mage-os/framework-message-queue/Consumer/Config/Env',
        'vendor/mage-os/framework-message-queue/Publisher/Config/Env',
        'vendor/mage-os/module-backend/Model/Auth/Credential',
        'vendor/mage-os/module-passkey-auth/Controller/Adminhtml/Credentials',
        'vendor/mage-os/module-passkey-auth/Model/ResourceModel/Credential',
        'vendor/openai-php/client/src/Responses/Vaults/Credentials',
    ];
    private const RUNTIME_FILES = [
        'vendor/aws/aws-sdk-php/src/Credentials/Credentials.php',
        'vendor/illuminate/support/Env.php',
        'vendor/mage-os/framework-message-queue/Config/Reader/Env.php',
        'vendor/mage-os/module-cardinal-commerce/Model/Adminhtml/Source/Environment.php',
        'vendor/mage-os/module-config/Model/Placeholder/Environment.php',
        'vendor/mage-os/module-passkey-auth/Model/Credential.php',
        'vendor/mage-os/module-passkey-auth/Model/Data/Credential.php',
        'vendor/mage-os/module-passkey-auth/Model/ResourceModel/Credential.php',
        'vendor/mtdowling/jmespath.php/src/Env.php',
        'vendor/web-auth/webauthn-lib/src/Credential.php',
        'vendor/web-token/jwt-framework/src/Bundle/DependencyInjection/Source/KeyManagement/JWKSource/Secret.php',
        'vendor/wikimedia/less.php/lib/Less/Environment.php',
    ];

    // SecureDelegate #6 records the upstream revisions and review for these exact occurrences.
    private const REVIEWED = [
        'vendor/aws/aws-sdk-php/src/data/ebs/2019-11-02/api-2.json.php' => [
            'a43c8134f3143d5c16bf9371af31929f5f93dbdf6ee85cfdbb3548763c05c733',
            'generic-api-key' => ['3:3159:3:3189'],
        ],
        'vendor/aws/aws-sdk-php/src/data/mediastore-data/2017-09-01/api-2.json.php' => [
            '794dec17ea4c243ab7d6fe7098ca8323f9ee5ffba5ab277ff5d2d575da1b1c28',
            'generic-api-key' => ['3:2194:3:2224'],
        ],
        'vendor/aws/aws-sdk-php/src/data/network-firewall/2020-11-12/api-2.json.php' => [
            'e0557069e4903e8925e33c9775ba7643b660e90d75f9679e1c6c64b1d507e5ff',
            'generic-api-key' => ['3:6948:3:6979'],
        ],
        'vendor/aws/aws-sdk-php/src/data/network-firewall/2020-11-12/paginators-1.json.php' => [
            '147b25796a1a251d7a77f7cbdc99c9fa0d337ffa4fc88fba4a3d0f57a0f37cc7',
            'generic-api-key' => ['3:946:3:980'],
        ],
        'vendor/aws/aws-sdk-php/src/data/omics/2022-11-28/api-2.json.php' => [
            'e7f8ca34708b53386514b7f356e26d031c263d9f8a3a0e7037dae5ea3f1598d3',
            'generic-api-key' => ['3:68996:3:69026'],
        ],
        'vendor/aws/aws-sdk-php/src/data/payment-cryptography/2021-09-14/api-2.json.php' => [
            '3c1a917eef3c9dd3066fd224c741d6ef1d2820449f8ce45053de92c81f575887',
            'generic-api-key' => [
                '3:23797:3:23859', '3:23940:3:23992', '3:24123:3:24169', '3:24173:3:24239', '3:43071:3:43123', '3:43327:3:43373', '3:43455:3:43528',
            ],
        ],
        'vendor/aws/aws-sdk-php/src/data/redshift/2012-12-01/paginators-1.json.php' => [
            '7945e363faeef40153badbc529a216a4940823ebbbc6d9ba9735842b155abd66',
            'generic-api-key' => ['3:3949:3:3984'],
        ],
        'vendor/aws/aws-sdk-php/src/data/runtime.lex.v2/2020-08-07/api-2.json.php' => [
            '3fd4dc7e29c1f9ed70f44df55e81c89dcc086d5a5363e20864dc46a8bac45ca3',
            'generic-api-key' => ['3:3495:3:3525'],
        ],
        'vendor/aws/aws-sdk-php/src/data/runtime.lex/2016-11-28/api-2.json.php' => [
            '8dc85cc7671811469387f31b0618352cd13687802c2e5fba2fd4c3947bf5bfb5',
            'generic-api-key' => ['3:2065:3:2095'],
        ],
        'vendor/aws/aws-sdk-php/src/data/s3/2006-03-01/api-2.json.php' => [
            '7c2e22cb59691991bbc5d92a377bfbe81a7e1d9ca58cced58e250000d2084b3e',
            'generic-api-key' => ['3:41122:3:41152'],
        ],
        'vendor/colinmollenhour/cache-backend-redis/Cm/Cache/Backend/Redis.php' => [
            '2b2406e5eb7cc98448a2e6454e600793ef1465ee4ffda39f03c72da187e4864f',
            'generic-api-key' => ['61:19:61:90'],
        ],
        'vendor/phpseclib/phpseclib/phpseclib/Crypt/Common/Formats/Keys/OpenSSH.php' => [
            '57c221a46b7fd1e7c54032c5372018c4583c7512eebae7c1d841cd38c1a85f82',
            'private-key' => ['220:18:222:50'],
        ],
        'vendor/phpseclib/phpseclib/phpseclib/Crypt/Common/Formats/Keys/PKCS8.php' => [
            'd31a12a77f95b2197c9750b43785fd4711277992b6d0af43736b3152d0e793e4',
            'private-key' => ['661:18:663:42'],
        ],
        'vendor/symfony/mime/MimeTypes.php' => [
            '88b2f427cdd6f890cd46ee316fd615eecd23c5f158d8948adb7737a5bc937945',
            'generic-api-key' => ['2838:33:2838:62'],
        ],
        'vendor/web-token/jwt-framework/src/Library/Core/Util/ECKey.php' => [
            '8ad09439ff5823608d494f3b3d96bff62f7712e02699210843bad7058581857d',
            'private-key' => ['118:18:121:53'],
        ],
        'vendor/mage-os/framework/Config/ConfigOptionsListConstants.php' => [
            'd91f3cc695144d1419c37b04c5f7bd72a21cd6b9dbff022a734eea76c174c372',
            'generic-api-key' => ['178:19:178:94'],
        ],
        'vendor/mage-os/framework/Oauth/OauthInterface.php' => [
            '4c691c010fc3bc77403cd4074b9a45a28842024f16a15dc31e419c57eed0c4a5',
            'generic-api-key' => ['132:15:132:69', '133:15:133:74', '134:15:134:64', '135:15:135:65'],
        ],
        'vendor/mage-os/framework/System/Ftp.php' => [
            '6980c7dae719a9b74fad351546366f010bda12e091105cbad341e5b247291817',
            'credential-literal' => ['126'],
        ],
        'vendor/mage-os/framework/Url.php' => [
            'ae07bd0a3a294906744e96051fa1a31e6bc9e06c47c7db8a302baa79fef3baf9',
            'credential-literal' => ['49'],
        ],
        'vendor/deeplcom/deepl-php/src/TranslatorOptions.php' => [
            '84a6e01df2725de22dbbb12508739c2b2eadb0d0e32e340e53519576eae29b2b',
            'credential-literal' => ['74'],
        ],
        'vendor/mage-os/module-ai-base/src/Api/ServiceImporterInterface.php' => [
            '3fdd847552b25b0aad8e328adc173be32b323a5a24fab134957ace241d94a172',
            'credential-literal' => ['46', '71'],
        ],
    ];

    public const CLI = 'vendor/n98/magerun2-dist/n98-magerun2';
    public const LAUNCHER = 'vendor/bin/n98-magerun2';
    public const DOC_LINK = 'vendor/php-db/phpdb/docs/book/index.md';
    public const DOC_TARGET = 'vendor/php-db/phpdb/README.md';

    private const WEBP = 'vendor/rosell-dk/webp-convert/src/Convert/Converters/Binaries/';
    private const BINARIES = [
        self::CLI => '76c931312f3ab6a5a5e1dbd40544cf43f9ecab176bca6a3597ebf4a3413fe270',
        self::WEBP . 'cwebp-060-fbsd' => 'e5cbea11c97fadffe221fdf57c093c19af2737e4bbd2cb3cd5e908de64286573',
        self::WEBP . 'cwebp-060-solaris' => '1febaffbb18e52dc2c524cda9eefd00c6db95bc388732868999c0f48deb73b4f',
        self::WEBP . 'cwebp-061-linux-x86-64' => '916623e5e9183237c851374d969aebdb96e0edc0692ab7937b95ea67dc3b2568',
        self::WEBP . 'cwebp-103-linux-x86-64-static' => 'ab96f01b49336da8b976c498528080ff614112d5985da69943b48e0cb1c5228a',
        self::WEBP . 'cwebp-110-linux-x86-64' => '1603b07b592876dd9fdaa62b44aead800234c9474ff26dc7dd01bc0f4785c9c6',
        self::WEBP . 'cwebp-110-mac-10_15' => 'bfce742da09b959f9f2929ba808fed9ade25c8025530434b6a47d217a6d2ceb5',
        self::WEBP . 'cwebp-110-windows-x64.exe' => '442682869402f92ad2c8b3186c02b0ea6d6da68d2f908df38bf905b3411eb9fb',
        self::WEBP . 'cwebp-120-linux-x86-64' => 'f1b7dc03e95535a6b65852de07c0404be4dba078af48369f434ee39b2abf8f4e',
        self::WEBP . 'cwebp-120-windows-x64.exe' => '2849fd06012a9eb311b02a4f8918ae4b16775693bc21e95f4cc6a382eac299f9',
    ];

    public const NON_RUNTIME = [
        'app/code/Magefan/Blog/postman/rest_collection.json',
        'app/code/Yireo/NextGenImages/renovate.json',
        'setup/README.md',
        'vendor/avstudnitz/scopehint2/readme.md',
        'vendor/duosecurity/duo_universal_php/README.md',
        'vendor/firebase/php-jwt/README.md',
        'vendor/google-gemini-php/client/README.md',
        'vendor/mage-os/framework-stomp/README.md',
        'vendor/mage-os/magento2-base/setup/README.md',
    ];

    public static function reviewed(string $path, string $digest, string $rule, string $span): bool
    {
        $reference = self::REVIEWED[$path] ?? null;
        return $reference !== null && $reference[0] === $digest
            && in_array($span, $reference[$rule] ?? [], true);
    }

    public static function binaryDigest(string $path): ?string
    {
        return self::BINARIES[$path] ?? null;
    }

    public static function runtimeKind(string $path): ?int
    {
        if (str_starts_with($path, 'vendor/magento/')) {
            $path = 'vendor/mage-os/' . substr($path, strlen('vendor/magento/'));
        }
        if (in_array($path, self::RUNTIME_DIRECTORIES, true)) {
            return 0040000;
        }
        return in_array($path, self::RUNTIME_FILES, true) ? 0100000 : null;
    }
}
