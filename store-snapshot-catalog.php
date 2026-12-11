<?php
/*
 * Copyright (c)  MageLens
 */

declare(strict_types=1);

final class SnapshotCatalog
{
    private function __construct(private PDO $db, private string $prefix) {}

    public static function discover(string $environment, string $configuration, ?string $store, ?string $home): array
    {
        if (!class_exists(PDO::class) || !in_array('mysql', PDO::getAvailableDrivers(), true)) {
            throw new SnapshotError('Enable PHP pdo_mysql to discover storefront pages from the installed Magento database.');
        }
        try {
            $env = SnapshotConfig::parse($environment);
        } catch (SnapshotError) {
            throw new SnapshotError('Automatic storefront discovery needs a literal app/etc/env.php deployment configuration.');
        }
        $config = SnapshotConfig::parse($configuration);
        $db = $env['db']['connection']['default'] ?? [];
        $prefix = $env['db']['table_prefix'] ?? '';
        if (!is_string($prefix) || !preg_match('/\A[A-Za-z0-9_]{0,40}\z/D', $prefix)) {
            throw new SnapshotError('The Magento database table prefix is invalid.');
        }
        try {
            $connection = self::connect($db);
            $connection->exec('SET TRANSACTION READ ONLY');
            $connection->beginTransaction();
            $catalog = new self($connection, $prefix);
            $selected = $catalog->store($store);
            [$urls, $usesStoreCode] = $catalog->urls($selected, $env, $config, $home);
            // Magento can disregard a URL's store code when the host restricts the website or store group.
            $requiresStoreIdentity = (bool) $catalog->select(<<<'SQL'
                SELECT 1 FROM `{prefix}store`
                WHERE store_id > 0 AND is_active = 1 AND store_id <> ?
                    AND (? = 0 OR website_id <> ? OR group_id <> ?)
                LIMIT 1
                SQL, [$selected['store_id'], (int) $usesStoreCode, $selected['website_id'], $selected['group_id']])->fetchColumn();
            $scopes = isset($config['scopes']['stores'][$selected['code']]) ? null : $catalog->scopes();
            return [$selected['code'], $urls, $scopes, $requiresStoreIdentity];
        } catch (PDOException) {
            throw new SnapshotError('Cannot read the installed Magento database. Run SecureDelegate where app/etc/env.php can connect to it.');
        }
    }

    private static function connect(array $config): PDO
    {
        $host = $config['host'] ?? null;
        $database = $config['dbname'] ?? null;
        $user = $config['username'] ?? null;
        $password = $config['password'] ?? '';
        if (!is_string($host) || $host === '' || !is_string($database) || $database === ''
            || !is_string($user) || !is_string($password) || preg_match('/[;\x00-\x1f]/', $host . $database)) {
            throw new SnapshotError('Automatic storefront discovery needs the default MySQL connection in app/etc/env.php.');
        }
        $address = explode(':', $host, 2);
        $socket = $config['unix_socket'] ?? (str_starts_with($address[1] ?? '', '/') ? $address[1] : null);
        $port = $config['port'] ?? ($socket === null ? ($address[1] ?? 3306) : 3306);
        if (!ctype_digit((string) $port) || (int) $port < 1 || (int) $port > 65535
            || ($socket !== null && (!is_string($socket) || !str_starts_with($socket, '/') || preg_match('/[;\x00-\x1f]/', $socket)))) {
            throw new SnapshotError('The Magento database address in app/etc/env.php is invalid.');
        }
        $location = $socket === null ? 'host=' . $address[0] . ';port=' . $port : 'unix_socket=' . $socket;
        $options = [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_EMULATE_PREPARES => false,
            PDO::ATTR_TIMEOUT => 5, PDO::MYSQL_ATTR_LOCAL_INFILE => false];
        $driverOptions = $config['driver_options'] ?? [];
        foreach ([PDO::MYSQL_ATTR_SSL_CA, PDO::MYSQL_ATTR_SSL_CAPATH, PDO::MYSQL_ATTR_SSL_CERT,
            PDO::MYSQL_ATTR_SSL_KEY, PDO::MYSQL_ATTR_SSL_CIPHER, PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT] as $option) {
            if (isset($driverOptions[$option])) {
                $options[$option] = $driverOptions[$option];
            }
        }
        return new PDO("mysql:$location;dbname=$database;charset=utf8mb4", $user, $password, $options);
    }

    private function select(string $sql, array $parameters = []): PDOStatement
    {
        // Only fixed table names and a validated Magento prefix become SQL identifiers.
        $statement = $this->db->prepare(str_replace('{prefix}', $this->prefix, $sql));
        $statement->execute($parameters);
        return $statement;
    }

    private function store(?string $code): array
    {
        $store = $this->select(<<<'SQL'
            SELECT s.code, s.store_id, s.website_id, s.group_id, w.code AS website_code, g.root_category_id
            FROM `{prefix}store` AS s
            JOIN `{prefix}store_website` AS w ON w.website_id = s.website_id
            JOIN `{prefix}store_group` AS g ON g.group_id = s.group_id
            WHERE s.store_id > 0 AND s.is_active = 1 AND (? IS NULL OR s.code = ?)
            ORDER BY w.is_default DESC, (g.group_id = w.default_group_id) DESC,
                (s.store_id = g.default_store_id) DESC, s.store_id
            LIMIT 1
            SQL, [$code, $code])->fetch(PDO::FETCH_ASSOC);
        if (!$store || !SnapshotConfig::storeCode($store['code']) || ($code !== null && $store['code'] !== $code)) {
            throw new SnapshotError('No matching active storefront was found in the Magento database.');
        }
        return $store;
    }

    private function scopes(): array
    {
        $scopes = [];
        foreach ([
            'websites' => ['SELECT website_id, code, default_group_id, sort_order, is_default FROM `{prefix}store_website`', 'code'],
            'groups' => ['SELECT group_id, code, website_id, root_category_id, default_store_id FROM `{prefix}store_group`', 'group_id'],
            'stores' => ['SELECT store_id, code, website_id, group_id, sort_order, is_active FROM `{prefix}store`', 'code'],
        ] as $scope => [$sql, $key]) {
            $scopes[$scope] = array_column($this->select($sql)->fetchAll(PDO::FETCH_ASSOC), null, $key);
        }
        return $scopes;
    }

    private function urls(array $store, array $env, array $config, ?string $home): array
    {
        $configRows = $this->select(<<<'SQL'
            SELECT scope, path, value FROM `{prefix}core_config_data`
            WHERE ((scope = 'stores' AND scope_id = ?) OR (scope = 'websites' AND scope_id = ?)
                OR (scope = 'default' AND scope_id = 0))
            AND path IN ('web/secure/use_in_frontend', 'web/secure/base_url', 'web/unsecure/base_url',
                'web/secure/base_link_url', 'web/unsecure/base_link_url', 'web/seo/use_rewrites', 'web/url/use_store')
            SQL, [$store['store_id'], $store['website_id']])->fetchAll(PDO::FETCH_ASSOC);
        $database = [];
        foreach ($configRows as $row) {
            $database[$row['scope']][$row['path']] = $row['value'];
        }
        $setting = static function (string $path, bool $defaultOnly = false) use ($store, $env, $config, $database): string {
            [$section, $group, $field] = explode('/', $path);
            $scopes = $defaultOnly ? ['default' => null]
                : ['stores' => $store['code'], 'websites' => $store['website_code'], 'default' => null];
            foreach ($scopes as $scope => $code) {
                $key = 'CONFIG__' . strtoupper($scope . '__' . ($code === null ? '' : $code . '__')
                    . str_replace('/', '__', $path));
                $overridden = getenv($key);
                $environment = $code === null ? ($env['system'][$scope] ?? []) : ($env['system'][$scope][$code] ?? []);
                $deployment = $code === null ? ($config['system'][$scope] ?? []) : ($config['system'][$scope][$code] ?? []);
                $value = ($overridden !== false ? $overridden : null)
                    ?? $environment[$section][$group][$field] ?? $deployment[$section][$group][$field]
                    ?? $database[$scope][$path] ?? null;
                if (is_scalar($value)) {
                    return (string) $value;
                }
            }
            return '';
        };
        $base = $link = $home;
        if ($home === null) {
            $protocol = $setting('web/secure/use_in_frontend') === '1' ? 'secure' : 'unsecure';
            $baseValues = [
                'unsecure' => $setting('web/unsecure/base_url') ?: '{{base_url}}',
                'secure' => $setting('web/secure/base_url') ?: '{{unsecure_base_url}}',
            ];
            $placeholder = '{{' . $protocol . '_base_url}}';
            $base = self::resolveUrlSetting($placeholder, $baseValues);
            $link = self::resolveUrlSetting($setting("web/$protocol/base_link_url") ?: $placeholder, $baseValues);
        }
        // Magento's request router reads Add Store Code to URLs at the default scope.
        $usesStoreCode = $setting('web/url/use_store', true) === '1';
        $storePath = $store['code'] . '/';
        $link = rtrim($link, '/') . '/';
        if ($home !== null && $usesStoreCode && str_ends_with($link, '/' . $storePath)) {
            $link = substr($link, 0, -strlen($storePath));
        }
        if ($setting('web/seo/use_rewrites') !== '1' && !str_ends_with($link, '/index.php/')) {
            $link .= 'index.php/';
        }
        if ($usesStoreCode) {
            $link .= $storePath;
        }
        $homepage = $usesStoreCode ? $link : ($home ?? rtrim($base, '/') . '/');
        return [['homepage' => $homepage,
            'pdp' => $link . 'catalog/product/view/id/' . $this->product($store) . '/',
            'plp' => $link . 'catalog/category/view/id/' . $this->category($store) . '/'], $usesStoreCode];
    }

    private static function resolveUrlSetting(string $value, array $baseValues): string
    {
        $resolved = [];
        while (preg_match('~\A\{\{(unsecure|secure)_base_url\}\}~', $value, $match) === 1) {
            [$placeholder, $protocol] = $match;
            if (isset($resolved[$protocol])) {
                break;
            }
            $resolved[$protocol] = true;
            $value = rtrim($baseValues[$protocol], '/') . '/' . ltrim(substr($value, strlen($placeholder)), '/');
        }
        if (str_contains($value, '{{')) {
            throw new SnapshotError('Cannot resolve the Magento storefront base URL. Supply the homepage override to identify the installed storefront.');
        }
        return $value;
    }

    private function product(array $store): int
    {
        // Prefer entities without rewrites while probing only direct routes absent from the rewrite table.
        $id = $this->select(<<<'SQL'
            SELECT p.entity_id FROM `{prefix}catalog_product_entity` AS p
            JOIN `{prefix}catalog_product_website` AS w ON w.product_id = p.entity_id AND w.website_id = ?
            JOIN `{prefix}eav_entity_type` AS e ON e.entity_type_code = 'catalog_product'
            JOIN `{prefix}eav_attribute` AS sa ON sa.entity_type_id = e.entity_type_id AND sa.attribute_code = 'status'
            JOIN `{prefix}eav_attribute` AS va ON va.entity_type_id = e.entity_type_id AND va.attribute_code = 'visibility'
            LEFT JOIN `{prefix}catalog_product_entity_int` AS ds ON ds.entity_id = p.entity_id AND ds.attribute_id = sa.attribute_id AND ds.store_id = 0
            LEFT JOIN `{prefix}catalog_product_entity_int` AS ss ON ss.entity_id = p.entity_id AND ss.attribute_id = sa.attribute_id AND ss.store_id = ?
            LEFT JOIN `{prefix}catalog_product_entity_int` AS dv ON dv.entity_id = p.entity_id AND dv.attribute_id = va.attribute_id AND dv.store_id = 0
            LEFT JOIN `{prefix}catalog_product_entity_int` AS sv ON sv.entity_id = p.entity_id AND sv.attribute_id = va.attribute_id AND sv.store_id = ?
            WHERE COALESCE(ss.value, ds.value) = 1 AND COALESCE(sv.value, dv.value) IN (2, 3, 4)
            AND NOT EXISTS (SELECT 1 FROM `{prefix}url_rewrite` AS r WHERE r.store_id = ?
                AND r.request_path IN (CONCAT('catalog/product/view/id/', p.entity_id),
                    CONCAT('catalog/product/view/id/', p.entity_id, '/')))
            ORDER BY EXISTS (SELECT 1 FROM `{prefix}url_rewrite` AS r
                WHERE r.entity_type = 'product' AND r.entity_id = p.entity_id), RAND() LIMIT 1
            SQL, [$store['website_id'], $store['store_id'], $store['store_id'], $store['store_id']])->fetchColumn();
        if (!$id) {
            throw new SnapshotError('The selected storefront has no enabled, visible product with an unrewritten direct route.');
        }
        return (int) $id;
    }

    private function category(array $store): int
    {
        $id = $this->select(<<<'SQL'
            SELECT c.entity_id FROM `{prefix}catalog_category_entity` AS c
            JOIN `{prefix}catalog_category_entity` AS root ON root.entity_id = ?
                AND c.path LIKE CONCAT(root.path, '/%')
            JOIN `{prefix}eav_entity_type` AS e ON e.entity_type_code = 'catalog_category'
            JOIN `{prefix}eav_attribute` AS a ON a.entity_type_id = e.entity_type_id AND a.attribute_code = 'is_active'
            WHERE NOT EXISTS (
                SELECT 1 FROM `{prefix}catalog_category_entity` AS parent
                LEFT JOIN `{prefix}catalog_category_entity_int` AS dv ON dv.entity_id = parent.entity_id
                    AND dv.attribute_id = a.attribute_id AND dv.store_id = 0
                LEFT JOIN `{prefix}catalog_category_entity_int` AS sv ON sv.entity_id = parent.entity_id
                    AND sv.attribute_id = a.attribute_id AND sv.store_id = ?
                WHERE (parent.entity_id = c.entity_id OR c.path LIKE CONCAT(parent.path, '/%'))
                    AND (parent.entity_id = root.entity_id OR parent.path LIKE CONCAT(root.path, '/%'))
                    AND COALESCE(sv.value, dv.value, 0) <> 1)
            AND NOT EXISTS (SELECT 1 FROM `{prefix}url_rewrite` AS r WHERE r.store_id = ?
                AND r.request_path IN (CONCAT('catalog/category/view/id/', c.entity_id),
                    CONCAT('catalog/category/view/id/', c.entity_id, '/')))
            ORDER BY EXISTS (SELECT 1 FROM `{prefix}url_rewrite` AS r
                WHERE r.entity_type = 'category' AND r.entity_id = c.entity_id), RAND() LIMIT 1
            SQL, [$store['root_category_id'], $store['store_id'], $store['store_id']])->fetchColumn();
        if (!$id) {
            throw new SnapshotError('The selected storefront has no enabled category with an unrewritten direct route.');
        }
        return (int) $id;
    }
}
