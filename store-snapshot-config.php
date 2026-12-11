<?php
/*
 * Copyright (c)  MageLens
 */

declare(strict_types=1);

final class SnapshotConfig
{
    private const FLAGS = [
        'checkout/options/guest_checkout', 'checkout/cart/redirect_to_cart', 'customer/create_account/confirm',
        'wishlist/general/active', 'newsletter/general/active', 'sales/reorder/allow',
        'cataloginventory/item_options/manage_stock', 'web/url/use_store',
        'carriers/flatrate/active', 'carriers/flatrate/sallowspecific', 'carriers/freeshipping/active',
        'carriers/tablerate/active', 'payment/checkmo/active', 'payment/checkmo/allowspecific',
        'payment/banktransfer/active', 'payment/paypal_express/active', 'payment/braintree/active',
        'payment/stripe_payments/active', 'carriers/ups/active', 'carriers/fedex/active',
        'carriers/usps/active', 'carriers/dhl/active',
    ];
    private const PATTERNS = [
        'catalog/search/min_query_length' => '[1-9][0-9]{0,2}',
        'tax/display/type' => '[1-3]',
        'currency/options/default' => '[A-Z]{3}',
        'general/country/allow' => '(?:[A-Z]{2}(?:,[A-Z]{2}){0,255})?',
        'carriers/flatrate/specificcountry' => '(?:[A-Z]{2}(?:,[A-Z]{2}){0,255})?',
        'payment/checkmo/specificcountry' => '(?:[A-Z]{2}(?:,[A-Z]{2}){0,255})?',
        'carriers/flatrate/type' => '[OIN]',
        'carriers/flatrate/price' => '[0-9]{1,8}(?:\.[0-9]{1,4})?',
        'general/locale/code' => '[a-z]{2,3}_[A-Z]{2}',
        'design/theme/theme_id' => '(?:[0-9]{1,10}|(?:frontend/)?[A-Za-z][A-Za-z0-9_]{0,30}/[A-Za-z][A-Za-z0-9_-]{0,30})',
    ];
    private const SCOPES = [
        'websites' => ['website_id', 'default_group_id', 'sort_order', 'is_default'],
        'groups' => ['group_id', 'website_id', 'root_category_id', 'default_store_id'],
        'stores' => ['store_id', 'website_id', 'group_id', 'sort_order', 'is_active'],
    ];

    private array $tokens;
    private int $position = 0;

    private function __construct(string $source)
    {
        $this->tokens = array_values(array_filter(token_get_all($source), static fn ($token) =>
            !is_array($token) || !in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)));
    }

    private function take(int|string $expected): bool
    {
        $token = $this->tokens[$this->position] ?? null;
        if ((is_array($token) ? $token[0] : $token) !== $expected) {
            return false;
        }
        $this->position++;
        return true;
    }

    private function expect(int|string $expected): void
    {
        if (!$this->take($expected)) {
            throw new SnapshotError('app/etc/config.php must contain a literal PHP return array.');
        }
    }

    private function literal(int $depth = 0): mixed
    {
        if ($depth > 48 || !isset($this->tokens[$this->position])) {
            throw new SnapshotError('app/etc/config.php contains unsupported PHP.');
        }
        if ($this->take('[')) {
            return $this->literalArray(']', $depth);
        }
        if ($this->take(T_ARRAY)) {
            $this->expect('(');
            return $this->literalArray(')', $depth);
        }
        $negative = $this->take('-');
        $token = $this->tokens[$this->position++] ?? [];
        [$type, $value] = is_array($token) ? $token + [null, null] : [null, null];
        if ($type === T_LNUMBER && preg_match('/\A(?:0|[1-9][0-9]{0,17})\z/D', $value)) {
            return $negative ? -(int) $value : (int) $value;
        }
        if ($type === T_DNUMBER && preg_match('/\A[0-9]{1,12}\.[0-9]{1,8}\z/D', $value)) {
            return $negative ? -(float) $value : (float) $value;
        }
        if (!$negative && $type === T_CONSTANT_ENCAPSED_STRING) {
            $inner = substr($value, 1, -1);
            if ($value[0] === "'") {
                return strtr($inner, ["\\'" => "'", '\\\\' => '\\']);
            }
            // Double-quoted strings with escapes are unrelated to the bounded export values.
            return str_contains($inner, '\\') ? null : $inner;
        }
        if (!$negative && $type === T_STRING) {
            return match (strtolower($value)) {
                'true' => true, 'false' => false, 'null' => null,
                default => throw new SnapshotError('app/etc/config.php contains unsupported PHP.'),
            };
        }
        throw new SnapshotError('app/etc/config.php contains unsupported PHP.');
    }

    private function literalArray(string $close, int $depth): array
    {
        $result = [];
        while (!$this->take($close)) {
            $value = $this->literal($depth + 1);
            if ($this->take(T_DOUBLE_ARROW)) {
                if (!is_string($value) && !is_int($value)) {
                    throw new SnapshotError('app/etc/config.php contains an unsupported array key.');
                }
                $result[$value] = $this->literal($depth + 1);
            } else {
                $result[] = $value;
            }
            if (!$this->take(',')) {
                $this->expect($close);
                break;
            }
        }
        return $result;
    }

    public static function parse(string $source): array
    {
        $parser = new self($source);
        $parser->expect(T_OPEN_TAG);
        if ($parser->take(T_DECLARE)) {
            $parser->expect('(');
            $name = $parser->tokens[$parser->position][1] ?? null;
            $parser->expect(T_STRING);
            $parser->expect('=');
            if ($name !== 'strict_types' || $parser->literal() !== 1) {
                throw new SnapshotError('app/etc/config.php contains an unsupported PHP declaration.');
            }
            $parser->expect(')');
            $parser->expect(';');
        }
        $parser->expect(T_RETURN);
        $result = $parser->literal();
        $parser->expect(';');
        $parser->take(T_CLOSE_TAG);
        if (!is_array($result) || isset($parser->tokens[$parser->position])) {
            throw new SnapshotError('app/etc/config.php must contain a literal PHP return array.');
        }
        return $result;
    }

    public static function storeCode(int|string $value): bool
    {
        return is_string($value) && preg_match('/\A[A-Za-z][A-Za-z0-9_]{0,31}\z/D', $value) === 1;
    }

    private static function selectedSettings(mixed $row): array
    {
        $selected = [];
        foreach (array_fill_keys(self::FLAGS, '[01]') + self::PATTERNS as $path => $pattern) {
            [$section, $group, $field] = explode('/', $path);
            $value = $row[$section][$group][$field] ?? null;
            if (!is_scalar($value) || (is_bool($value) && !in_array($path, self::FLAGS, true))) {
                continue;
            }
            $text = is_bool($value) ? (string) (int) $value : (string) $value;
            if (preg_match('~\A(?:' . $pattern . ')\z~D', $text) === 1) {
                $selected[$section][$group][$field] = in_array($path, self::FLAGS, true) ? (int) $text : $text;
            }
        }
        return $selected;
    }

    public static function export(string $source, string $store, ?array $databaseScopes = null): string
    {
        $config = self::parse($source);
        if ($databaseScopes !== null) {
            $config['scopes'] = $databaseScopes;
        }
        $output = ['modules' => []];
        foreach ((array) ($config['modules'] ?? []) as $name => $enabled) {
            if (!preg_match('/\A[A-Za-z][A-Za-z0-9]{0,62}_[A-Za-z0-9_]{1,96}\z/D', (string) $name)
                || !in_array($enabled, [0, 1, '0', '1', false, true], true)) {
                throw new SnapshotError('app/etc/config.php contains an invalid module declaration.');
            }
            $output['modules'][$name] = (int) $enabled;
        }
        if ($output['modules'] === []) {
            throw new SnapshotError('app/etc/config.php must list the installed Magento modules.');
        }
        $storeRow = $config['scopes']['stores'][$store] ?? null;
        if (!is_array($storeRow) || (array_key_exists('code', $storeRow) && $storeRow['code'] !== $store)) {
            throw new SnapshotError('The selected store view is missing from app/etc/config.php. Dump the installed Magento scopes before exporting.');
        }
        foreach (self::SCOPES as $scope => $fields) {
            foreach ((array) ($config['scopes'][$scope] ?? []) as $code => $row) {
                if ((!self::storeCode($code) && !($scope === 'groups' && is_int($code))) || !is_array($row)) {
                    throw new SnapshotError('app/etc/config.php contains an invalid store scope.');
                }
                $selected = [];
                foreach ($fields as $field) {
                    $value = $row[$field] ?? null;
                    if ((is_int($value) || is_string($value)) && ctype_digit((string) $value) && (int) $value <= 2147483647) {
                        $selected[$field] = (int) $value;
                    }
                }
                $routingCode = (string) $code;
                if ($scope === 'groups') {
                    // Magento keys groups by ID and uses the row's code during import. Stock groups can have a null code.
                    $routingCode = $row['code'] ?? null;
                    if (!array_key_exists('code', $row)
                        || ($routingCode !== null && (!is_string($routingCode) || !self::storeCode($routingCode)))) {
                        throw new SnapshotError('app/etc/config.php contains an invalid store group code.');
                    }
                }
                $selected['name'] = $routingCode ?? (string) $code;
                $selected['code'] = $routingCode;
                $output['scopes'][$scope][$code] = $selected;
            }
        }
        $selectedStore = $output['scopes']['stores'][$store];
        if (($selectedStore['store_id'] ?? 0) === 0 || ($selectedStore['is_active'] ?? 0) !== 1) {
            throw new SnapshotError('The selected store view must be an active storefront in app/etc/config.php.');
        }
        $default = self::selectedSettings($config['system']['default'] ?? []);
        if ($default !== []) {
            $output['system']['default'] = $default;
        }
        foreach (['websites', 'stores'] as $scope) {
            foreach ((array) ($config['system'][$scope] ?? []) as $code => $row) {
                if (self::storeCode($code) && ($selected = self::selectedSettings($row)) !== []) {
                    $output['system'][$scope][$code] = $selected;
                }
            }
        }
        return "<?php\nreturn " . var_export($output, true) . ";\n";
    }
}
