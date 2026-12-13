# Copyright (c)  MageLens

import gzip
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import threading
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


COLLECTOR = Path(__file__).with_name('store-snapshot.php').resolve()
PHP = os.environ.get('MAGELENS_SNAPSHOT_PHP') or shutil.which('php')
SCANNER = os.environ.get('MAGELENS_SNAPSHOT_GITLEAKS') or shutil.which('gitleaks')
PHAR = os.environ.get('MAGELENS_SNAPSHOT_PHAR')
UPSTREAM = os.environ.get('MAGELENS_SNAPSHOT_UPSTREAM_FIXTURE')
MYSQL_HOST = os.environ.get('MAGELENS_SNAPSHOT_TEST_MYSQL_HOST')
if PHAR and not (PHP and SCANNER and Path(PHAR).is_file()):
    raise RuntimeError('Packaged CLI tests require PHP, Gitleaks and an existing PHAR')
EXPORTER = [PHP, str(Path(PHAR).resolve() if PHAR else COLLECTOR)]
CANARY = 'DEMO_SNAPSHOT_EXCLUSION_80791'


def read_tar_file(archive, path):
    with archive.extractfile(path) as entry:
        return entry.read()


class Storefront(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append(self.path)
        status, content_type, body = self.server.pages.get(self.path, (404, 'text/html', b'not found'))
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        if status == 302:
            self.send_header('Location', '/')
        for header, value in self.server.evidence.get(self.path, ()):
            self.send_header(header, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


@unittest.skipUnless(PHP and SCANNER, 'Requires PHP CLI with curl and Gitleaks')
class SnapshotTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='securedelegate fixture ')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'shop'
        self.output = Path(self.temp.name) / 'export'
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Storefront)
        self.server.requests = []
        self.server.evidence = {}
        self.server.pages = {url: (200, 'text/html; charset=UTF-8', b'<html>maintenance</html>')
                             for url in ('/', '/product.html', '/category.html')}
        self.server_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.server_thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        for path in ('app/autoload.php', 'app/bootstrap.php', 'app/etc/NonComposerComponentRegistration.php',
                     'app/etc/di.xml', 'app/etc/registration_globlist.php', 'app/etc/vendor_path.php',
                     'pub/index.php', 'vendor/autoload.php', 'vendor/composer/ClassLoader.php',
                     'vendor/composer/autoload_real.php', 'app/design/frontend/Merchant/theme/theme.xml',
                     'vendor/private/addon/registration.php', 'vendor/private/addon/Session/Manager.php', 'lib/web/store.js'):
            self.put(path, f'/* installed bytes: {path} */\n')
        self.put('bin/magento', '#!/usr/bin/env php\n').chmod(0o755)
        self.put('composer.json', json.dumps({'name': 'magento/project-community-edition',
                                             'autoload': {'files': ['app/etc/NonComposerComponentRegistration.php']}}))
        stock = {'name': 'magento/product-community-edition', 'version': '2.4.9', 'type': 'metapackage'}
        private = {'name': 'private/addon', 'version': '1.0.0', 'type': 'magento2-module',
                   'autoload': {'files': ['registration.php']}}
        self.put('composer.lock', json.dumps({'packages': [stock, private]}))
        self.put('vendor/composer/installed.json',
                 json.dumps({'packages': [stock, {**private, 'install-path': '../private/addon'}]}))
        self.put('vendor/composer/autoload_files.php', """<?php
$vendorDir = dirname(__DIR__);
$baseDir = dirname($vendorDir);
return array(
    '00000000000000000000000000000001' => $vendorDir . '/private/addon/registration.php',
    '00000000000000000000000000000002' => $baseDir . '/app/etc/NonComposerComponentRegistration.php',
);
""")
        self.put('vendor/composer/autoload_static.php', r"""<?php
namespace Composer\Autoload;
class ComposerStaticInitFixture
{
    public static $files = array (
        '00000000000000000000000000000001' => __DIR__ . '/..' . '/private/addon/registration.php',
        '00000000000000000000000000000002' => __DIR__ . '/../..' . '/app/etc/NonComposerComponentRegistration.php',
    );
}
""")
        self.put('app/etc/config.php', f"""<?php declare(strict_types=1);
return array(
    'modules' => ['Magento_Store' => 1, 'Merchant_Addon' => true],
    'system' => [
        'default' => ['payment' => ['checkmo' => ['active' => '1', 'password' => '{CANARY}']]],
        'stores' => ['default' => ['checkout' => ['options' => ['guest_checkout' => '0']]]],
    ],
    'scopes' => [
        'groups' => [
            0 => ['group_id' => 0, 'code' => null],
            1 => ['group_id' => 1, 'code' => 'main_website_store', 'name' => '{CANARY}'],
        ],
        'stores' => [
            'default' => ['store_id' => '1', 'code' => 'default', 'group_id' => 1, 'is_active' => 1, 'name' => '{CANARY}'],
            'inactive' => ['store_id' => '2', 'code' => 'inactive', 'group_id' => 1, 'is_active' => 0],
        ],
    ],
    'crypt' => ['key' => '{CANARY}'],
);
""")

    def put(self, path, text):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
        return target

    def run_export(self, urls=None, scanner=None, store='default', extra=(), key=None, php_options=(), environment=None,
                   standalone=False):
        entry = str(COLLECTOR) if standalone else EXPORTER[1]
        scanners = [scanner] if scanner else ([] if PHAR and not standalone else [SCANNER])
        return subprocess.run([PHP, *php_options, entry, store, str(self.output),
                               *(urls or self.urls()), *scanners, *extra], cwd=self.root,
                              input=key, text=True, capture_output=True, timeout=60,
                              env={**os.environ, **(environment or {})})

    def urls(self):
        return [f'http://127.0.0.1:{self.server.server_port}{path}' for path in self.server.pages]

    def catalog_fixture(self):
        prefix = 'sd_' + os.urandom(5).hex() + '_'
        home, pdp, plp = '/store/', '/store/index.php/catalog/product/view/id/13/', '/store/index.php/catalog/category/view/id/5/'
        self.server.pages = {url: (200, 'text/html', b'<html>storefront</html>') for url in (home, pdp, plp)}
        # A non-default ID, conflicting scopes, a distinct website and prefixed tables.
        schema = self.put('catalog.sql', f"""
CREATE TABLE {prefix}store (store_id INT, website_id INT, group_id INT, code VARCHAR(32), is_active INT, sort_order INT);
CREATE TABLE {prefix}store_website (website_id INT, code VARCHAR(32), default_group_id INT, is_default INT, sort_order INT);
CREATE TABLE {prefix}store_group (group_id INT, code VARCHAR(32), website_id INT, default_store_id INT, root_category_id INT);
CREATE TABLE {prefix}core_config_data (scope VARCHAR(12), scope_id INT, path VARCHAR(80), value TEXT);
CREATE TABLE {prefix}eav_entity_type (entity_type_id INT, entity_type_code VARCHAR(32));
CREATE TABLE {prefix}eav_attribute (attribute_id INT, entity_type_id INT, attribute_code VARCHAR(32));
CREATE TABLE {prefix}catalog_product_entity (entity_id INT);
CREATE TABLE {prefix}catalog_product_website (product_id INT, website_id INT);
CREATE TABLE {prefix}catalog_product_entity_int (entity_id INT, attribute_id INT, store_id INT, value INT);
CREATE TABLE {prefix}catalog_category_entity (entity_id INT, path VARCHAR(32));
CREATE TABLE {prefix}catalog_category_entity_int LIKE {prefix}catalog_product_entity_int;
CREATE TABLE {prefix}url_rewrite (entity_type VARCHAR(32), entity_id INT, store_id INT, request_path VARCHAR(255));
INSERT INTO {prefix}store VALUES (1, 1, 1, 'other', 0, 0), (7, 2, 2, 'default', 1, 0);
INSERT INTO {prefix}store_website VALUES (1, 'other', 1, 0, 0), (2, 'main', 2, 1, 0);
INSERT INTO {prefix}store_group VALUES (1, 'other', 1, 1, 3), (2, 'main', 2, 7, 2);
INSERT INTO {prefix}core_config_data VALUES
  ('default', 0, 'web/unsecure/base_url', 'http://example.invalid/'),
  ('websites', 2, 'web/unsecure/base_url', '{self.urls()[0]}'),
  ('stores', 7, 'web/seo/use_rewrites', '0');
INSERT INTO {prefix}eav_entity_type VALUES (3, 'catalog_category'), (4, 'catalog_product');
INSERT INTO {prefix}eav_attribute VALUES (1, 4, 'status'), (2, 4, 'visibility'), (3, 3, 'is_active');
INSERT INTO {prefix}catalog_product_entity VALUES (11), (12), (13), (14), (15);
INSERT INTO {prefix}catalog_product_website VALUES (11, 2), (12, 2), (13, 2), (14, 1), (15, 2);
INSERT INTO {prefix}catalog_product_entity_int VALUES
 (11, 1, 0, 1), (11, 1, 7, 2), (11, 2, 0, 4), (12, 1, 0, 1), (12, 2, 0, 4),
 (13, 1, 0, 2), (13, 1, 7, 1), (13, 2, 0, 4), (14, 1, 0, 1), (14, 2, 0, 4),
 (15, 1, 0, 1), (15, 2, 0, 1);
INSERT INTO {prefix}catalog_category_entity VALUES (2, '1/2'), (3, '1/3'), (4, '1/2/4'),
 (5, '1/2/5'), (6, '1/2/6'), (7, '1/2/7'), (8, '1/3/8'), (9, '1/2/7/9');
INSERT INTO {prefix}catalog_category_entity_int VALUES (2, 3, 0, 1), (3, 3, 0, 1), (4, 3, 0, 1),
 (5, 3, 0, 0), (5, 3, 7, 1), (6, 3, 0, 1), (7, 3, 0, 1), (7, 3, 7, 0), (8, 3, 0, 1), (9, 3, 0, 1);
INSERT INTO {prefix}url_rewrite VALUES ('product', 12, 7, 'product.html'),
 ('category', 4, 7, 'category.html'), ('custom', 0, 7, 'catalog/category/view/id/6');
""")
        connection = {'host': MYSQL_HOST, 'dbname': 'snapshot', 'username': 'snapshot', 'password': 'snapshot-test'}
        php_connection = ', '.join(f"'{key}' => '{value}'" for key, value in connection.items())
        self.put('app/etc/env.php', f"<?php return ['db' => ['table_prefix' => '{prefix}', "
                 f"'connection' => ['default' => [{php_connection}]]], 'crypt' => ['key' => '{CANARY}']];")
        config = self.root / 'app/etc/config.php'
        config.write_text(config.read_text().replace("'store_id' => '1'", "'store_id' => '7'"))
        mysql = [PHP, '-r', '$d = new PDO($argv[1], "snapshot", "snapshot-test"); '
                 '$d->exec(file_get_contents($argv[2]));', f'mysql:host={MYSQL_HOST};dbname=snapshot', str(schema)]
        subprocess.run(mysql, capture_output=True, check=True)
        return prefix, schema, mysql, (home, pdp, plp)

    def discover_export(self, store='default', home=None):
        arguments = [store, str(self.output), *([home] if home else []), *([] if PHAR else [SCANNER])]
        return subprocess.run([*EXPORTER, *arguments], cwd=self.root, stdin=subprocess.DEVNULL,
                              text=True, capture_output=True, timeout=60)

    @unittest.skipUnless(MYSQL_HOST, 'Requires the isolated storefront MySQL fixture')
    def test_discovers_and_probes_storefront_without_input(self):
        prefix, schema, mysql, pages = self.catalog_fixture()
        arguments = [] if PHAR else ['default', str(self.output), SCANNER]
        environment = {**os.environ, 'HOME': str(self.root.parent)}
        environment.pop('MAGELENS_SNAPSHOT_TARGET_PHP', None)
        result = subprocess.run([*EXPORTER, *arguments], cwd=self.root, stdin=subprocess.DEVNULL,
                                text=True, capture_output=True, env=environment, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.server.requests, list(pages))
        output = next(self.root.parent.glob('securedelegate-*')) if PHAR else self.output
        self.assertEqual(output.stat().st_mode & 0o777, 0o700)
        self.assertIn(str(output / 'snapshot.tar.gz'), result.stdout)
        self.assertEqual(sorted(path.name for path in output.iterdir()),
                         ['manifest.json', 'php-compatibility.json', 'snapshot.tar.gz', 'snapshot.tar.gz.sha256'])
        with tarfile.open(output / 'snapshot.tar.gz', 'r:gz') as archive:
            receipt = json.loads(read_tar_file(archive, 'magelens-snapshot.json'))
            php = subprocess.check_output([PHP, '-r', 'echo PHP_VERSION;'], text=True)
            self.assertEqual(receipt['phpVersion'], php)
            self.assertEqual(receipt.get('targetPhp', receipt['phpVersion']), '8.4.28')
            report = json.loads((output / 'php-compatibility.json').read_text())
            self.assertEqual(report['exporterPhp'], php)
            self.assertEqual(report['targetPhp'], '8.4.28')
            self.assertEqual(report['targetPhpSource'], 'MageLens v1.10.0')
            self.assertEqual(receipt['storeCode'], 'default')
            self.assertEqual(receipt['storefrontReachability'], {'homepage': 200, 'pdp': 200, 'plp': 200})
            self.assertNotIn('app/etc/env.php', archive.getnames())
        self.assertNotIn(CANARY, result.stdout + result.stderr)

        if PHAR:
            bad = self.put('app/code/Merchant/Mail/Sender.php',
                           '<?php class Sender { function __construct(stdClass $manager = null) {} }')
            self.server.requests.clear()
            rejected = subprocess.run([*EXPORTER], cwd=self.root, stdin=subprocess.DEVNULL,
                                      text=True, capture_output=True, timeout=60,
                                      env={**environment, 'MAGELENS_SNAPSHOT_TARGET_PHP': '8.4.28'})
            self.assertEqual(self.server.requests, list(pages))
            self.assertEqual(rejected.returncode, 1, rejected.stdout + rejected.stderr)
            self.assertIn('PHP compatibility blocked the snapshot', rejected.stderr)
            failures = list(self.root.parent.glob('securedelegate-*.php-compatibility-*'))
            self.assertEqual(len(failures), 1)
            report = json.loads((failures[0] / 'php-compatibility.json').read_text())
            self.assertEqual(report['exporterPhp'], php)
            self.assertEqual(report['targetPhp'], '8.4.28')
            self.assertEqual(report['findings'][0]['parameter'], '$manager')
            self.assertEqual(list(self.root.parent.glob('securedelegate-*/snapshot.tar.gz')), [output / 'snapshot.tar.gz'])
            self.assertEqual(list(self.root.parent.glob('securedelegate-*/snapshot.tar.gz.sha256')),
                             [output / 'snapshot.tar.gz.sha256'])
            bad.unlink()

        schema.write_text(f"INSERT INTO {prefix}url_rewrite VALUES "
                          "('product', 13, 7, 'another-friendly-url.html'), "
                          "('custom', 0, 7, 'catalog/product/view/id/12/');")
        subprocess.run(mysql, capture_output=True, check=True)
        self.put('app/etc/config.php', "<?php return ['modules' => ['Magento_Store' => 1]];")
        self.server.requests.clear()
        fallback_output = self.root.parent / 'fallback'
        arguments = ['default', str(fallback_output), self.urls()[0], *([] if PHAR else [SCANNER])]
        result = subprocess.run([*EXPORTER, *arguments], cwd=self.root, stdin=subprocess.DEVNULL,
                                text=True, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.server.requests, list(pages))
        with tarfile.open(fallback_output / 'snapshot.tar.gz', 'r:gz') as archive:
            self.assertIn(b"'store_id' => 7", read_tar_file(archive, 'app/etc/config.php'))

    @unittest.skipUnless(MYSQL_HOST, 'Requires the isolated storefront MySQL fixture')
    def test_shared_base_urls_require_identity_for_each_unscoped_probe(self):
        prefix, schema, mysql, pages = self.catalog_fixture()
        schema.write_text(f"""
INSERT INTO {prefix}store VALUES (8, 2, 2, 'preview', 1, 0);
INSERT INTO {prefix}core_config_data VALUES ('stores', 8, 'web/seo/use_rewrites', '0');
INSERT INTO {prefix}catalog_product_entity_int VALUES (11, 1, 8, 2), (12, 1, 8, 2), (13, 1, 8, 1);
INSERT INTO {prefix}catalog_category_entity_int VALUES (5, 3, 8, 1), (6, 3, 8, 0), (7, 3, 8, 0);
""")
        subprocess.run(mysql, capture_output=True, check=True)
        result = self.discover_export(store='preview')
        self.blocked(result, 'store identity evidence')
        self.assertEqual(self.server.requests, [pages[0]])

        self.server.requests.clear()
        for page in pages[:2]:
            self.server.evidence[page] = [('X-MageLens-Store-Code', 'preview')]
        self.blocked(self.discover_export(store='preview'), 'Storefront plp requires store identity evidence')
        self.assertEqual(self.server.requests, list(pages))

        self.server.evidence[pages[2]] = [('X-MageLens-Store-Code', 'default')]
        self.blocked(self.discover_export(store='preview'), 'different store or page type')
        self.server.evidence[pages[2]] = [('X-MageLens-Store-Code', 'preview')]
        result = self.discover_export(store='preview')
        self.assertEqual(result.returncode, 0, result.stderr)
        with tarfile.open(self.output / 'snapshot.tar.gz', 'r:gz') as archive:
            self.assertEqual(json.loads(read_tar_file(archive, 'magelens-snapshot.json'))['storeCode'], 'preview')

        self.output = self.output.with_name('scoped-export')
        schema.write_text(f"INSERT INTO {prefix}core_config_data VALUES "
                          "('default', 0, 'web/url/use_store', '1');")
        subprocess.run(mysql, capture_output=True, check=True)
        scoped_home = '/store/index.php/preview/'
        scoped_pages = (scoped_home, *(path.replace('/index.php/', '/index.php/preview/') for path in pages[1:]))
        self.server.pages.update({path: (200, 'text/html', b'<html>storefront</html>') for path in scoped_pages})
        self.server.requests.clear()
        result = self.discover_export(store='preview', home=f'{self.urls()[0]}index.php/preview/')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.server.requests, list(scoped_pages))

    @unittest.skipUnless(MYSQL_HOST, 'Requires the isolated storefront MySQL fixture')
    def test_coded_urls_require_identity_across_website_or_store_group_scopes(self):
        prefix, schema, mysql, pages = self.catalog_fixture()
        schema.write_text(f"""
UPDATE {prefix}store SET is_active = 1 WHERE code = 'other';
INSERT INTO {prefix}core_config_data VALUES ('default', 0, 'web/url/use_store', '1');
""")
        subprocess.run(mysql, capture_output=True, check=True)
        scoped_pages = ('/store/index.php/default/',
                        *(path.replace('/index.php/', '/index.php/default/') for path in pages[1:]))
        self.server.pages = {path: (200, 'text/html', b'<html>Scoped host default storefront</html>')
                             for path in scoped_pages}
        override = f'http://localhost:{self.server.server_port}{scoped_pages[0]}'
        self.blocked(self.discover_export(home=override), 'Storefront homepage requires store identity evidence')
        self.assertEqual(self.server.requests, [scoped_pages[0]])

        # A separate store group within one website can also limit the allowed store views.
        schema.write_text(f"UPDATE {prefix}store SET website_id = 2 WHERE code = 'other'; "
                          f"UPDATE {prefix}store_group SET website_id = 2 WHERE group_id = 1;")
        subprocess.run(mysql, capture_output=True, check=True)
        self.server.requests.clear()
        for path, page_type in zip(scoped_pages[:2], ('homepage', 'pdp')):
            self.server.evidence[path] = [('X-MageLens-Store-Code', 'default'), ('X-MageLens-Page-Type', page_type)]
        self.blocked(self.discover_export(), 'Storefront plp requires store identity evidence')
        self.assertEqual(self.server.requests, list(scoped_pages))

        self.server.evidence[scoped_pages[2]] = [('X-MageLens-Store-Code', 'other')]
        self.blocked(self.discover_export(home=override), 'different store or page type')
        self.server.evidence[scoped_pages[2]] = [('X-MageLens-Store-Code', 'default'), ('X-MageLens-Page-Type', 'plp')]
        result = self.discover_export(home=override)
        self.assertEqual(result.returncode, 0, result.stderr)
        with tarfile.open(self.output / 'snapshot.tar.gz', 'r:gz') as archive:
            receipt = json.loads(read_tar_file(archive, 'magelens-snapshot.json'))
            self.assertEqual(receipt['storefrontChecks'], {
                page: {'storeCode': 'default', 'pageType': page} for page in ('homepage', 'pdp', 'plp')
            })

    @unittest.skipUnless(MYSQL_HOST, 'Requires the isolated storefront MySQL fixture')
    def test_secure_base_url_resolves_magento_placeholders(self):
        prefix, schema, mysql, pages = self.catalog_fixture()
        schema.write_text(f"""
INSERT INTO {prefix}core_config_data VALUES
  ('stores', 7, 'web/secure/use_in_frontend', '1'),
  ('stores', 7, 'web/secure/base_url', '{{{{unsecure_base_url}}}}'),
  ('stores', 7, 'web/secure/base_link_url', '{{{{secure_base_url}}}}');
""")
        subprocess.run(mysql, capture_output=True, check=True)
        result = self.discover_export()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.server.requests, list(pages))

        self.output = self.output.with_name('inherited-secure-base-url')
        self.server.requests.clear()
        schema.write_text(f"DELETE FROM {prefix}core_config_data WHERE path='web/secure/base_url';")
        subprocess.run(mysql, capture_output=True, check=True)
        result = self.discover_export()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.server.requests, list(pages))

        self.output = self.output.with_name('cyclic-base-url')
        self.server.requests.clear()
        schema.write_text(f"UPDATE {prefix}core_config_data SET value='{{{{secure_base_url}}}}' "
                          "WHERE scope='websites' AND path='web/unsecure/base_url';")
        subprocess.run(mysql, capture_output=True, check=True)
        self.blocked(self.discover_export(), 'homepage override')
        self.assertEqual(self.server.requests, [])

    def blocked(self, result, message):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(message, result.stderr)
        self.assertNotIn(CANARY, result.stdout + result.stderr)
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.root.parent.glob('.magelens-snapshot-*')), [])

    def masking_inputs(self, rules=None):
        names = self.root.parent / 'names.json'
        names.write_text(json.dumps(rules if rules is not None else [['Acmeline']]))
        return names, self.root.parent / 'recovery.sealed'

    def preview_mask(self, names, key='a1' * 32):
        result = self.run_export(extra=('--preview-names', str(names)), key=key)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout, re.search(r'Rule 1 → ([A-Za-z0-9]+)', result.stdout)[1]

    def mask_export(self, names, mapping, key='a1' * 32, **kwargs):
        return self.run_export(extra=('--mask-names', str(names), str(mapping)), key=key, **kwargs)

    def restore(self, mode, mapping, archive, output, kit=None, key='a1' * 32, php_options=()):
        inputs = [str(kit)] if kit is not None else []
        return subprocess.run([PHP, *php_options, EXPORTER[1], mode, str(mapping), str(archive), *inputs, str(output)],
                              cwd=self.root, input=key, text=True, capture_output=True, timeout=60)

    @staticmethod
    def seal_snapshot_digest(mapping, digest, name='Acmeline', alias='Aaaaaaaa'):
        subprocess.run([PHP, '-r', "class SnapshotError extends RuntimeException {} "
                        "require $argv[1]; (new SnapshotNames([['name' => $argv[3], 'alias' => $argv[4]]]))"
                        "->seal($argv[2], hex2bin(str_repeat('a1', 32)), $argv[5]);",
                        str(COLLECTOR.with_name('store-snapshot-names.php')), str(mapping), name, alias, digest], check=True)

    @staticmethod
    def write_kit_manifest(bundle, snapshot):
        digest = hashlib.sha256(snapshot.read_bytes()).hexdigest()
        bundle.writestr('delivery/manifest.json', json.dumps({'sourceSnapshotSha256': digest}))

    def test_mask_preview_export_boot_and_restore(self):
        names, mapping = self.masking_inputs()
        excluded = ('.git/objects/deleted-secret', 'auth.json', 'vendor/composer/dump.sql',
                    'vendor/composer/.env.production', 'app/code/Merchant/Addon/private.key')
        for path in excluded:
            self.put(path, CANARY)
        module = 'app/code/Acmeline/Badge'
        self.put(f'{module}/Block/Acmeline.php', r"""<?php
namespace Acmeline\Badge\Block;
final class Acmeline
{
    public static function html(): string
    {
        return '<h1 id="acmeline-badge" data-owner="ACMELINE">Acmeline</h1>';
    }
}
""")
        self.put(f'{module}/etc/module.xml', '<module name="Acmeline_Badge"/>')
        self.put(f'{module}/view/frontend/layout/acmeline_badge.xml',
                 r'<block class="Acmeline\Badge\Block\Acmeline" name="acmeline.badge"/>')
        config = self.root / 'app/etc/config.php'
        config.write_text(config.read_text().replace('Merchant_Addon', 'Acmeline_Badge'))
        for path in ('composer.lock', 'vendor/composer/installed.json', 'vendor/composer/autoload_files.php',
                     'vendor/composer/autoload_static.php'):
            file = self.root / path
            file.write_text(file.read_text().replace('private/addon', 'acmeline/addon'))
        (self.root / 'vendor/private').rename(self.root / 'vendor/acmeline')
        self.put('vendor/composer/autoload_psr4.php', r"""<?php
return ['Acmeline\\Badge\\' => [__DIR__ . '/../../app/code/Acmeline/Badge']];
""")
        self.put('vendor/acmeline/addon/registration.php', '<?php return "Acmeline";\n')
        self.put('pub/index.php', r"""<?php
$root = dirname(__DIR__);
$config = require $root . '/app/etc/config.php';
if (empty($config['modules']['Acmeline_Badge'])) {
    exit(2);
}
foreach (require $root . '/vendor/composer/autoload_files.php' as $file) {
    require $file;
}
spl_autoload_register(static function ($class) use ($root) {
    foreach (require $root . '/vendor/composer/autoload_psr4.php' as $prefix => [$directory]) {
        if (str_starts_with($class, $prefix)) {
            require $directory . '/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
        }
    }
});
echo Acmeline\Badge\Block\Acmeline::html();
""")
        preview, alias = self.preview_mask(names)
        lower = alias.lower()
        self.assertNotIn('acmeline', preview.lower())
        self.assertEqual((len(alias), alias[0]), (len('Acmeline'), 'A'))
        self.assertFalse(self.output.exists())
        self.assertFalse(mapping.exists())

        result = self.mask_export(names, mapping)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(alias, result.stdout)
        self.assertNotIn('acmeline', (result.stdout + result.stderr).lower())
        self.assertEqual(mapping.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(b'Acmeline', mapping.read_bytes())
        archive = self.output / 'snapshot.tar.gz'
        manifest = self.output / 'manifest.json'
        self.assertNotIn('acmeline', manifest.read_text().lower())
        self.assertEqual(sorted(path.name for path in self.output.iterdir()),
                         ['manifest.json', 'php-compatibility.json', 'snapshot.tar.gz', 'snapshot.tar.gz.sha256'])
        masked = self.root.parent / 'masked-shop'
        with tarfile.open(archive, 'r:gz') as snapshot:
            self.assertTrue(set(excluded).isdisjoint(snapshot.getnames()))
            self.assertNotIn(names.name, snapshot.getnames())
            self.assertNotIn(mapping.name, snapshot.getnames())
            for path in snapshot.getnames():
                self.assertNotIn('acmeline', path.lower())
                content = read_tar_file(snapshot, path)
                self.assertNotIn(b'acmeline', content.lower())
                self.assertNotIn(CANARY.encode(), content)
                self.assertNotIn(b'a1' * 32, content)
            self.assertIn(f'app/code/{alias}/Badge/Block/{alias}.php', snapshot.getnames())
            self.assertIn(f'vendor/{lower}/addon/registration.php', snapshot.getnames())
            snapshot.extractall(masked)
        boot = subprocess.run([PHP, str(masked / 'pub/index.php')], cwd=masked, text=True, capture_output=True)
        self.assertEqual(boot.returncode, 0, boot.stderr)
        self.assertIn(f'<h1 id="{lower}-badge" data-owner="{alias.upper()}">{alias}</h1>', boot.stdout)

        restored = self.root.parent / 'restored-shop'
        result = self.restore('restore-snapshot', mapping, archive, restored)
        self.assertEqual(result.returncode, 0, result.stderr)
        for path in (f'{module}/Block/Acmeline.php', f'{module}/etc/module.xml', 'pub/index.php',
                     'vendor/acmeline/addon/registration.php', 'vendor/composer/autoload_psr4.php'):
            self.assertEqual((restored / path).read_bytes(), (self.root / path).read_bytes(), path)
        original_page = subprocess.check_output([PHP, str(self.root / 'pub/index.php')], cwd=self.root, text=True)
        self.assertEqual(subprocess.check_output([PHP, str(restored / 'pub/index.php')], cwd=restored, text=True),
                         original_page)

        kit = self.root.parent / 'kit.zip'
        with zipfile.ZipFile(kit, 'w') as bundle:
            self.write_kit_manifest(bundle, archive)
            bundle.writestr(f'tests/{lower}-badge.spec.mjs', f"import {{selector}} from './fixtures/{lower}.mjs';\n"
                            "if (!process.argv[2].includes(selector)) process.exit(1);\n")
            bundle.writestr(f'tests/fixtures/{lower}.mjs', f'export const selector = \'id="{lower}-badge"\';\n')
            bundle.writestr(f'tests/__snapshots__/{alias}.snap', f'{alias.upper()} badge\n')
        suite = self.root.parent / 'restored-kit'
        result = self.restore('restore-kit', mapping, archive, suite, kit=kit)
        self.assertEqual(result.returncode, 0, result.stderr)
        spec = suite / 'tests/acmeline-badge.spec.mjs'
        self.assertIn('./fixtures/acmeline.mjs', spec.read_text())
        self.assertEqual((suite / 'tests/__snapshots__/Acmeline.snap').read_text(), 'ACMELINE badge\n')
        if shutil.which('node'):
            subprocess.run(['node', str(spec), original_page], check=True)

    def test_masking_rejects_changes_to_format_extensions(self):
        names, mapping = self.masking_inputs([['Less']])
        self.put('app/code/Merchant/Badge/view/frontend/web/styles.LESS', '.less-badge { color: red; }\n')
        self.blocked(self.mask_export(names, mapping), 'file extension')
        self.assertFalse(mapping.exists())

    def test_masking_keeps_composer_lock_fresh_and_restores_original_bytes(self):
        names, mapping = self.masking_inputs()
        composer = json.loads((self.root / 'composer.json').read_text())
        composer.update(name='acmeline/storefront', description='Synthetic Magento build', license='proprietary',
                        require={'magento/product-community-edition': '2.4.9', 'private/addon': '1.0.0'},
                        config={'platform': {'php': '8.4.0'}})
        lock = json.loads((self.root / 'composer.lock').read_text())
        lock['packages-dev'] = []

        def content_hash(package_name, policy, requirement='1.0.0'):
            payload = {'config': {'platform': {'php': '8.4.0'}}, 'name': package_name,
                       'require': {'magento/product-community-edition': '2.4.9', 'private/addon': requirement}}
            if policy is not None:
                payload['config']['policy'] = policy
            encoded = json.dumps(payload, separators=(',', ':')).replace('/', r'\/')
            return hashlib.md5(encoded.encode(), usedforsecurity=False).hexdigest()

        composer['config']['policy'] = {'advisories': {'block': True}}
        original_composer = self.put('composer.json', json.dumps(composer, indent=2) + '\n')
        for include_policy in (True, False):
            with self.subTest(include_policy=include_policy):
                policy = composer['config']['policy'] if include_policy else None
                original_hash = content_hash(composer['name'], policy)
                lock['packages'][1]['extra'] = {'content-hash': original_hash}
                lock['content-hash'] = original_hash
                original_lock = self.put('composer.lock', json.dumps(lock, indent=4) + '\n')
                self.output = self.root.parent / f'export-{include_policy}'
                recovery = mapping.with_name(f'recovery-{include_policy}.sealed')
                result = self.mask_export(names, recovery)
                self.assertEqual(result.returncode, 0, result.stderr)
                archive = self.output / 'snapshot.tar.gz'
                with tarfile.open(archive, 'r:gz') as snapshot:
                    composer_bytes = read_tar_file(snapshot, 'composer.json')
                    lock_bytes = read_tar_file(snapshot, 'composer.lock')
                    masked_composer = json.loads(composer_bytes)
                    masked_lock = json.loads(lock_bytes)
                    self.assertNotEqual(masked_composer['name'], composer['name'])
                    self.assertEqual(masked_lock['content-hash'], content_hash(masked_composer['name'], policy))
                    self.assertNotEqual(masked_lock['content-hash'], original_hash)
                    self.assertEqual(masked_lock['packages'][1]['extra']['content-hash'], original_hash)
                restored = self.root.parent / f'restored-{include_policy}'
                result = self.restore('restore-snapshot', recovery, archive, restored)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((restored / 'composer.json').read_bytes(), original_composer.read_bytes())
                self.assertEqual((restored / 'composer.lock').read_bytes(), original_lock.read_bytes())

                def write_kit(kit, store_composer, store_lock):
                    files = {'src/composer.json': store_composer, 'src/composer.lock': store_lock,
                             'composer.lock': lock_bytes}
                    digests = {path: hashlib.sha256(body).hexdigest() for path, body in files.items()}
                    inventory = json.dumps({path: [0o644, digest] for path, digest in digests.items()}).encode()
                    with zipfile.ZipFile(kit, 'w') as bundle:
                        bundle.writestr('magelens/manifest.json', json.dumps({
                            'sourceSnapshotSha256': hashlib.sha256(archive.read_bytes()).hexdigest(),
                            'payloadDigest': hashlib.sha256(inventory).hexdigest(),
                            'files': {path: digest for path, digest in digests.items() if path.startswith('src/')},
                        }))
                        bundle.writestr('magelens/files.json', inventory)
                        for path, body in files.items():
                            bundle.writestr(path, body)

                kit = self.root.parent / f'kit-{include_policy}.zip'
                write_kit(kit, composer_bytes, lock_bytes)
                restored_kit = self.root.parent / f'restored-kit-{include_policy}'
                result = self.restore('restore-kit', recovery, archive, restored_kit, kit=kit)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((restored_kit / 'src/composer.json').read_bytes(), original_composer.read_bytes())
                self.assertEqual((restored_kit / 'src/composer.lock').read_bytes(), original_lock.read_bytes())
                self.assertEqual(json.loads((restored_kit / 'composer.lock').read_bytes())['content-hash'],
                                 masked_lock['content-hash'])
                manifest = json.loads((restored_kit / 'magelens/manifest.json').read_bytes())
                index = json.loads((restored_kit / 'magelens/files.json').read_bytes())
                for path in ('src/composer.json', 'src/composer.lock'):
                    digest = hashlib.sha256((restored_kit / path).read_bytes()).hexdigest()
                    self.assertEqual(manifest['files'][path], digest)
                    self.assertEqual(index[path][1], digest)

                changed_composer = {**masked_composer, 'require': {**masked_composer['require'], 'private/addon': '^1.0'}}
                changed_hash = content_hash(masked_composer['name'], policy, '^1.0')
                self.assertNotEqual(changed_hash, masked_lock['content-hash'])
                changed_lock = {**masked_lock, 'content-hash': changed_hash}
                for variant, kit_composer, kit_lock in (
                    ('stale', composer_bytes, json.dumps({**masked_lock, 'content-hash': original_hash}).encode()),
                    ('fresh', json.dumps(changed_composer).encode(), json.dumps(changed_lock).encode()),
                    ('lock-only', composer_bytes, lock_bytes + b'\n'),
                    ('manifest-only', composer_bytes + b'\n', lock_bytes),
                ):
                    with self.subTest(variant=variant):
                        write_kit(kit, kit_composer, kit_lock)
                        rejected = self.root.parent / f'rejected-kit-{include_policy}-{variant}'
                        result = self.restore('restore-kit', recovery, archive, rejected, kit=kit)
                        self.assertNotEqual(result.returncode, 0, result.stdout)
                        self.assertIn('Composer files differ from the reviewed snapshot', result.stderr)
                        self.assertFalse(rejected.exists())

    def test_masking_rejects_an_existing_stale_composer_lock(self):
        names, mapping = self.masking_inputs()
        composer = json.loads((self.root / 'composer.json').read_text())
        composer.update(name='acmeline/storefront', require={'private/addon': '1.0.0'})
        original_inputs = {key: composer[key] for key in ('name', 'require')}
        encoded = json.dumps(original_inputs, separators=(',', ':')).replace('/', r'\/')
        lock = json.loads((self.root / 'composer.lock').read_text())
        lock['content-hash'] = hashlib.md5(encoded.encode(), usedforsecurity=False).hexdigest()
        original_lock = self.put('composer.lock', json.dumps(lock))
        composer['require']['private/addon'] = '^1.0'
        self.put('composer.json', json.dumps(composer))

        self.blocked(self.run_export(extra=('--preview-names', str(names)), key='a1' * 32), 'stale Composer lock')
        self.blocked(self.mask_export(names, mapping), 'stale Composer lock')
        self.assertFalse(mapping.exists())
        self.assertEqual(json.loads(original_lock.read_text()), lock)

    def test_restore_kit_requires_matching_source_snapshot_digest(self):
        names, mapping = self.masking_inputs()
        self.put('app/code/Acmeline/Badge/etc/module.xml', '<module name="Acmeline_Badge"/>')
        result = self.mask_export(names, mapping)
        self.assertEqual(result.returncode, 0, result.stderr)
        first = self.output.rename(self.root.parent / 'first-export') / 'snapshot.tar.gz'
        result = self.mask_export(names, self.root.parent / 'second.sealed', key='b2' * 32)
        self.assertEqual(result.returncode, 0, result.stderr)
        alias = re.search(r'Rule 1 → ([A-Za-z0-9]+)', result.stdout)[1]
        second = self.output / 'snapshot.tar.gz'
        self.assertNotEqual(hashlib.sha256(first.read_bytes()).digest(), hashlib.sha256(second.read_bytes()).digest())

        output = self.root.parent / 'restored-tests'
        kit = self.root.parent / 'kit.zip'
        for folder, manifest, diagnostic in (
            ('delivery', None, 'source snapshot digest'),
            ('delivery', {'sourceSnapshotSha256': 'unknown'}, 'source snapshot digest'),
            ('delivery', {'sourceSnapshotSha256': hashlib.sha256(second.read_bytes()).hexdigest()}, 'does not match'),
            ('magelens', {'sourceSnapshotSha256': 'unknown'}, 'source snapshot digest'),
            ('magelens', {'sourceSnapshotSha256': hashlib.sha256(second.read_bytes()).hexdigest()}, 'does not match'),
        ):
            with self.subTest(layout=folder, manifest=manifest):
                with zipfile.ZipFile(kit, 'w') as bundle:
                    bundle.writestr(f'tests/{alias}.spec.js', f'const selector = "#{alias.lower()}-badge";\n')
                    if folder == 'magelens':
                        # The legacy manifest cannot override the current customer manifest.
                        self.write_kit_manifest(bundle, first)
                    if manifest is not None:
                        bundle.writestr(f'{folder}/manifest.json', json.dumps(manifest))
                result = self.restore('restore-kit', mapping, first, output, kit=kit)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(diagnostic, result.stderr)
                self.assertFalse(output.exists())

    def test_restore_kit_rebuilds_local_inventory_in_both_customer_layouts(self):
        names, mapping = self.masking_inputs()
        self.put('app/code/Acmeline/Badge/etc/module.xml', '<module name="Acmeline_Badge"/>')
        exported = self.mask_export(names, mapping)
        self.assertEqual(exported.returncode, 0, exported.stderr)
        archive = self.output / 'snapshot.tar.gz'
        snapshot_bytes = archive.read_bytes()
        digest = hashlib.sha256(snapshot_bytes).hexdigest()
        alias = re.search(r'Rule 1 → ([A-Za-z0-9]+)', exported.stdout)[1].lower()
        spec = f'playwright/e2e/{alias}.spec.js'
        source = f'src/app/code/{alias}/README.md'
        fixture = f'playwright/fixtures/{alias}.php'
        case = {'file': spec, 'titlePath': [f'{alias} badge'], 'caseId': 'badge-visible', 'helperFiles': [],
                'line': 1, 'column': 1}
        identity = {'customerSha': '0' * 40, 'runner': 'playwright', 'attempt': 'generated-1'}

        def sha(body):
            return hashlib.sha256(body.encode()).hexdigest()

        for folder, report in (('magelens', 'coverage/original-verification'), ('delivery', 'verified-report')):
            with self.subTest(layout=folder):
                profile = ('playwright/fixtures/selection' if folder == 'magelens' else 'functional-tests') + '/store-extract.json'
                bodies = {
                    spec: f'const selector = "#{alias}-badge";\n', source: f'{alias}\n',
                    fixture: f'<?php return "{alias}";\n',
                    profile: json.dumps({'storeCode': alias}),
                    f'{folder}/shard-plan.json': json.dumps({'version': 1, 'shards': [
                        {'id': 1, 'reason': 'Check the storefront badge', 'specs': [spec], 'domains': [
                            {'key': 'storefront', 'area': 'Storefront', 'caseIds': [case['caseId']]},
                        ]},
                    ]}),
                }
                bodies[f'{folder}/case-map.json'] = json.dumps({
                    **identity, 'version': 1,
                    'files': [{'file': spec, 'sha256': sha(bodies[spec])}], 'tests': [case],
                })
                indexed = {path: [0o755 if path == fixture else 0o644, sha(body)] for path, body in bodies.items()}
                inventory = json.dumps(indexed)
                masked_manifest = {
                    **identity, 'sourceSnapshotSha256': digest, 'payloadDigest': sha(inventory),
                    'customerCi': True, 'externalCaseMapping': True, 'gaps': [], 'diagnostic': False,
                    'repository': 'example/store', 'applicationRoot': '.', 'storeCode': alias, 'requestedCount': 1,
                    'cases': [{'id': case['caseId'], 'batch': 1, 'area': 'Storefront'}],
                    'files': {source: sha(bodies[source])}, 'configDigest': sha(bodies[profile]),
                    'shardPlanDigest': sha(bodies[f'{folder}/shard-plan.json']),
                }
                if folder == 'magelens':
                    masked_manifest['customerLayout'] = 1
                receipt = json.dumps({'file': spec, 'payloadDigest': masked_manifest['payloadDigest']})
                kit = self.root.parent / f'{folder}.zip'
                with zipfile.ZipFile(kit, 'w') as bundle:
                    bundle.writestr(f'{folder}/manifest.json', json.dumps(masked_manifest))
                    bundle.writestr(f'{folder}/files.json', inventory)
                    bundle.writestr(f'{report}/results.json', receipt)
                    for path, body in bodies.items():
                        entry = zipfile.ZipInfo(path)
                        entry.external_attr = (0o100000 | indexed[path][0]) << 16
                        bundle.writestr(entry, body)
                original_kit = kit.read_bytes()
                restored = self.root.parent / f'restored-{folder}'
                result = self.restore('restore-kit', mapping, archive, restored, kit=kit)
                self.assertEqual(result.returncode, 0, result.stderr)
                restored_manifest = json.loads((restored / folder / 'manifest.json').read_text())
                restored_inventory = (restored / folder / 'files.json').read_bytes()
                self.assertEqual(restored_manifest['payloadDigest'], hashlib.sha256(restored_inventory).hexdigest())
                self.assertEqual(restored_manifest['sourceSnapshotSha256'], digest)
                index = json.loads(restored_inventory)
                self.assertEqual(set(index), {path.replace(alias, 'acmeline') for path in bodies})
                for path, (mode, file_digest) in index.items():
                    target = restored / path
                    self.assertEqual(target.stat().st_mode & 0o777, mode)
                    self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), file_digest)
                restored_spec = spec.replace(alias, 'acmeline')
                restored_source = source.replace(alias, 'acmeline')
                case_map = json.loads((restored / folder / 'case-map.json').read_text())
                self.assertEqual(case_map['files'], [{'file': restored_spec, 'sha256': index[restored_spec][1]}])
                self.assertEqual(case_map['tests'][0]['titlePath'], ['acmeline badge'])
                self.assertEqual(restored_manifest['files'], {restored_source: index[restored_source][1]})
                self.assertEqual(restored_manifest['configDigest'], index[profile][1])
                self.assertEqual(restored_manifest['shardPlanDigest'], index[f'{folder}/shard-plan.json'][1])
                self.assertEqual((restored / fixture.replace(alias, 'acmeline')).read_text(), '<?php return "acmeline";\n')
                self.assertEqual((restored / report / 'results.json').read_text(), receipt)
                self.assertEqual(kit.read_bytes(), original_kit)
                self.assertEqual(archive.read_bytes(), snapshot_bytes)

    def test_restore_kit_preserves_snapshot_digest_containing_hex_alias(self):
        archive = self.root.parent / 'snapshot.tar.gz'
        for number in range(32):
            content = f'Synthetic snapshot fixture {number}\n'.encode()
            entry = tarfile.TarInfo('lib/README.md')
            entry.size = len(content)
            with tarfile.open(archive, 'w:gz', format=tarfile.USTAR_FORMAT) as snapshot:
                snapshot.addfile(entry, io.BytesIO(content))
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            match = re.search('[a-f]{4}', digest)
            if match:
                break
        self.assertIsNotNone(match)
        alias = match[0]
        name = f'{alias[0]}xyz'
        mapping = self.root.parent / 'recovery.sealed'
        self.seal_snapshot_digest(mapping, digest, name, alias)
        restored_source = self.root.parent / 'restored-snapshot'
        result = self.restore('restore-snapshot', mapping, archive, restored_source)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((restored_source / 'lib/README.md').is_file())
        kit = self.root.parent / 'kit.zip'
        with zipfile.ZipFile(kit, 'w') as bundle:
            self.write_kit_manifest(bundle, archive)
            bundle.writestr('tests/badge.spec.js', f'const selector = "#{alias}-badge";\n')
        restored = self.root.parent / 'restored'
        result = self.restore('restore-kit', mapping, archive, restored, kit=kit)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads((restored / 'delivery/manifest.json').read_text())['sourceSnapshotSha256'], digest)
        self.assertIn(f'#{name}-badge', (restored / 'tests/badge.spec.js').read_text())

    def test_restore_requires_a_gzip_source_even_with_matching_digests(self):
        # A gzip-looking filename must not let either legacy archive format through.
        source_file = self.put('style.css', 'body { display: block; }\n')
        tar_source = self.root.parent / 'uncompressed.tar.gz'
        zip_source = self.root.parent / 'legacy-zip.tar.gz'
        with tarfile.open(tar_source, 'w', format=tarfile.USTAR_FORMAT) as archive:
            archive.add(source_file, arcname='lib/style.css')
        with zipfile.ZipFile(zip_source, 'w') as archive:
            archive.write(source_file, arcname='lib/style.css')

        for source in (tar_source, zip_source):
            kit = source.with_suffix('.kit.zip')
            with zipfile.ZipFile(kit, 'w') as bundle:
                self.write_kit_manifest(bundle, source)
                bundle.writestr('tests/badge.spec.js', '// Aaaaaaaa\n')
            mapping = source.with_suffix('.recovery')
            self.seal_snapshot_digest(mapping, hashlib.sha256(source.read_bytes()).hexdigest())
            output = source.with_suffix('.restored')
            for mode, bundle in [('restore-snapshot', None), ('restore-kit', kit)]:
                with self.subTest(source=source.name, mode=mode):
                    result = self.restore(mode, mapping, source, output, kit=bundle)
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn('source snapshot must be a gzip-compressed TAR', result.stderr)
                    self.assertFalse(output.exists())
                    self.assertEqual(list(self.root.parent.glob('.magelens-snapshot-*')), [])

    def test_restore_kit_rejects_an_inconsistent_original_inventory(self):
        names, mapping = self.masking_inputs()
        exported = self.mask_export(names, mapping)
        self.assertEqual(exported.returncode, 0, exported.stderr)
        archive = self.output / 'snapshot.tar.gz'
        source_digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        path = 'playwright/e2e/badge.spec.js'
        old_body = b'// original spec\n'
        index = json.dumps({path: [0o644, hashlib.sha256(old_body).hexdigest()]})
        index_digest = hashlib.sha256(index.encode()).hexdigest()
        cases = (
            ('0' * 64, {path: old_body}, 'inventory differs from its manifest'),
            (index_digest, {path: b'// changed spec\n'}, 'file that differs from its recorded inventory'),
            (index_digest, {}, 'missing a file from its recorded inventory'),
            (index_digest, {path: old_body, 'playwright/e2e/extra.spec.js': b'// unlisted spec\n'},
             'unlisted file'),
            (index_digest, {path: old_body, 'playwright/support/helper.js': b'// unlisted helper\n'},
             'unlisted file'),
        )
        for number, (digest, entries, diagnostic) in enumerate(cases, 1):
            with self.subTest(diagnostic=diagnostic, entries=list(entries)):
                output = self.root.parent / f'restored-{number}'
                kit = self.root.parent / 'kit.zip'
                with zipfile.ZipFile(kit, 'w') as bundle:
                    bundle.writestr('magelens/manifest.json', json.dumps({
                        'sourceSnapshotSha256': source_digest, 'payloadDigest': digest,
                    }))
                    bundle.writestr('magelens/files.json', index)
                    for entry, body in entries.items():
                        bundle.writestr(entry, body)
                result = self.restore('restore-kit', mapping, archive, output, kit=kit)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(diagnostic, result.stderr)
                self.assertFalse(output.exists())

    def test_restore_kit_checks_supplied_file_digests_without_an_inventory(self):
        names, mapping = self.masking_inputs()
        self.put('app/code/Acmeline/Badge/etc/module.xml', '<module name="Acmeline_Badge"/>')
        exported = self.mask_export(names, mapping)
        self.assertEqual(exported.returncode, 0, exported.stderr)
        archive = self.output / 'snapshot.tar.gz'
        alias = re.search(r'Rule 1 → ([A-Za-z0-9]+)', exported.stdout)[1]
        source = f'src/app/code/{alias}/Badge/README.md'
        spec = f'playwright/e2e/{alias}.spec.js'
        profile = 'playwright/fixtures/selection/store-extract.json'
        plan = 'magelens/shard-plan.json'
        files = {
            source: alias.encode(), spec: f'// Check {alias}\n'.encode(),
            profile: json.dumps({'storeCode': alias.lower()}).encode(),
            plan: json.dumps({'shards': [{'specs': [spec]}]}).encode(),
        }
        def sha(body):
            return hashlib.sha256(body).hexdigest()

        files['magelens/case-map.json'] = json.dumps({'files': [{'file': spec, 'sha256': sha(files[spec])}]}).encode()
        manifest = {
            'sourceSnapshotSha256': sha(archive.read_bytes()), 'runner': 'playwright',
            'files': {source: sha(files[source])}, 'configDigest': sha(files[profile]),
            'shardPlanDigest': sha(files[plan]),
        }
        kit = self.root.parent / 'manifest-only-kit.zip'
        for number, changed in enumerate((None, source, spec, profile, plan)):
            with self.subTest(changed=changed):
                with zipfile.ZipFile(kit, 'w') as bundle:
                    bundle.writestr('magelens/manifest.json', json.dumps(manifest))
                    for path, body in files.items():
                        bundle.writestr(path, body + b'\n' if path == changed else body)
                output = self.root.parent / f'restored-manifest-only-{number}'
                result = self.restore('restore-kit', mapping, archive, output, kit=kit)
                if changed is None:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    restored_source = source.replace(alias, 'Acmeline')
                    self.assertEqual((output / restored_source).read_bytes(), b'Acmeline')
                    index = json.loads((output / 'magelens/files.json').read_bytes())
                    self.assertEqual(index[restored_source][1], sha(b'Acmeline'))
                else:
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertIn('differs from the digest recorded in its metadata', result.stderr)
                    self.assertFalse(output.exists())

    def test_masking_rejects_overlaps_alias_collisions_and_unsupported_references(self):
        path = 'app/code/Acmeline/Badge/view/frontend/web'
        self.put(f'{path}/badge.js', 'export const selector = "#acmeline-badge";\n')
        names, mapping = self.masking_inputs([['Acmeline'], ['Acmel']])
        self.blocked(self.mask_export(names, mapping), 'overlap')
        # These two four-letter names derive the same alias with the fixture key.
        names, mapping = self.masking_inputs([['Aaga'], ['Aagc']])
        self.blocked(self.mask_export(names, mapping), 'alias collision')
        names, mapping = self.masking_inputs()
        _, alias = self.preview_mask(names)
        collision = self.put(f'{path}/{alias}.js', 'export {};\n')
        self.blocked(self.mask_export(names, mapping), 'alias already occurs')
        collision.unlink()
        residue = self.put(f'{path}/shop.dat', 'This contains Acmeline in an unsupported file.\n')
        self.blocked(self.mask_export(names, mapping), 'unsupported')
        residue.unlink()
        encoded = self.put(f'{path}/encoded.js', r'export const name = "\u0041cmeline";')
        self.blocked(self.mask_export(names, mapping), 'encoded')
        encoded.unlink()
        odd_case = self.put(f'{path}/case.xml', '<badge name="AcmeLine"/>')
        self.blocked(self.mask_export(names, mapping), 'case variant')
        odd_case.unlink()
        self.put(f'{path}/extension.js', 'const api_secret = "Acmeline";\n')
        self.blocked(self.mask_export(names, mapping), 'Possible credential')
        self.assertFalse(mapping.exists())

    def test_masking_requires_the_final_secret_scan_to_pass(self):
        names, mapping = self.masking_inputs()
        self.put('app/code/Acmeline/Badge/etc/module.xml', '<module name="Acmeline_Badge"/>')
        _, alias = self.preview_mask(names)
        scanner = self.root.parent / 'check-both-scans'
        scanner.write_text('#!/bin/sh\n'
                           f'if grep -Fq {shlex.quote(alias)} scan/*.txt; then exit 2; fi\n'
                           f'exec {shlex.quote(SCANNER)} "$@"\n')
        scanner.chmod(0o700)
        self.blocked(self.mask_export(names, mapping, scanner=str(scanner)), 'scanning did not complete cleanly')
        self.assertFalse(mapping.exists())

    def test_masking_store_code_does_not_claim_probe_evidence_for_alias(self):
        names, mapping = self.masking_inputs()
        config = self.root / 'app/etc/config.php'
        config.write_text(config.read_text().replace("'default'", "'acmeline'"))
        for path, page in zip(self.server.pages, ('homepage', 'pdp', 'plp'), strict=True):
            self.server.evidence[path] = [('X-MageLens-Store-Code', 'acmeline'), ('X-MageLens-Page-Type', page)]
        result = self.mask_export(names, mapping, store='acmeline')
        self.assertEqual(result.returncode, 0, result.stderr)
        alias = re.search(r'Rule 1 → ([A-Za-z0-9]+)', result.stdout)[1]
        with tarfile.open(self.output / 'snapshot.tar.gz', 'r:gz') as snapshot:
            receipt = json.loads(read_tar_file(snapshot, 'magelens-snapshot.json'))
            self.assertEqual(receipt['storeCode'], alias.lower())
            self.assertEqual(receipt['storefrontReachability'], {'homepage': 200, 'pdp': 200, 'plp': 200})
            self.assertNotIn('storefrontChecks', receipt)
            self.assertNotIn(b'acmeline', read_tar_file(snapshot, 'app/etc/config.php'))

    def test_masking_rejects_changes_to_supported_configuration_keys(self):
        names, mapping = self.masking_inputs([['checkmo']])
        self.blocked(self.mask_export(names, mapping), 'change the snapshot configuration')
        self.assertFalse(mapping.exists())

    def test_masking_declared_mixed_case_and_private_key_exclusion(self):
        names, mapping = self.masking_inputs([['Acmeline', 'AcmeLine']])
        self.put('app/code/Acmeline/Badge/etc/module.xml', '<module name="AcmeLine_Badge"/>')
        key_source = self.put('app/code/Acmeline/Badge/view/frontend/web/fixture.txt', 'a1' * 32)
        self.blocked(self.mask_export(names, mapping), 'recovery key occurs')
        key_source.unlink()
        result = self.mask_export(names, mapping)
        self.assertEqual(result.returncode, 0, result.stderr)
        alias = re.search(r'Rule 1 → ([A-Za-z0-9]+)', result.stdout)[1]
        with tarfile.open(self.output / 'snapshot.tar.gz', 'r:gz') as snapshot:
            config = read_tar_file(snapshot, f'app/code/{alias}/Badge/etc/module.xml')
            self.assertIn(f'{alias[:4]}{alias[4].upper()}{alias[5:]}_Badge'.encode(), config)

    def test_restore_rejects_wrong_keys_tampering_and_unreviewed_inputs(self):
        names, mapping = self.masking_inputs()
        self.put('app/code/Acmeline/Badge/etc/module.xml', '<module name="Acmeline_Badge"/>')
        result = self.mask_export(names, mapping)
        self.assertEqual(result.returncode, 0, result.stderr)
        archive = self.output / 'snapshot.tar.gz'
        restored = self.root.parent / 'restored'
        result = self.restore('restore-snapshot', self.root.parent / 'missing.sealed', archive, restored)
        self.assertIn('recovery file', result.stderr)
        self.assertFalse(restored.exists())
        result = self.restore('restore-snapshot', mapping, archive, restored, key='a2' * 32)
        self.assertIn('authenticate', result.stderr)
        self.assertFalse(restored.exists())
        sealed = mapping.read_bytes()
        mapping.write_bytes(sealed[:-1] + bytes([sealed[-1] ^ 1]))
        result = self.restore('restore-snapshot', mapping, archive, restored)
        self.assertIn('authenticate', result.stderr)
        self.assertFalse(restored.exists())
        mapping.write_bytes(sealed)
        different = self.root.parent / 'different.tar.gz'
        different.write_bytes(archive.read_bytes() + b'modified')
        result = self.restore('restore-snapshot', mapping, different, restored)
        self.assertIn('does not match', result.stderr)
        self.assertFalse(restored.exists())
        kit = self.root.parent / 'kit.zip'
        with zipfile.ZipFile(kit, 'w') as bundle:
            self.write_kit_manifest(bundle, archive)
            bundle.writestr('valid/Avrzmilt.spec.js', '// Avrzmilt\n')
            bundle.writestr('../outside.js', '// Avrzmilt\n')
        result = self.restore('restore-kit', mapping, archive, restored, kit=kit)
        self.assertIn('unsafe path', result.stderr)
        self.assertFalse(restored.exists())
        self.assertFalse((self.root.parent / 'outside.js').exists())

    def test_exact_export_and_exclusions(self):
        for path in ('auth.json', 'app/etc/env.php', 'var/log/system.log', 'pub/media/private.png',
                     'generated/metadata/data.php', '.git/objects/deleted-secret', 'vendor/private/addon/.git',
                     'vendor/private/addon/auth.json', 'vendor/private/addon/runtime.sql',
                     'vendor/private/addon/.env.production', 'vendor/private/addon/runtime.env', 'app/code/Merchant/Addon/private.key'):
            self.put(path, CANARY)
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.server.requests, ['/', '/product.html', '/category.html'])
        manifest = json.loads((self.output / 'manifest.json').read_text())
        archive = self.output / 'snapshot.tar.gz'
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        self.assertEqual(manifest['format'], 'tar.gz')
        self.assertEqual(manifest['archiveSha256'], digest)
        self.assertEqual(manifest['archiveBytes'], archive.stat().st_size)
        self.assertEqual(manifest['storeCode'], 'default')
        self.assertEqual(manifest['storefrontReachability'], {'homepage': 200, 'pdp': 200, 'plp': 200})
        self.assertNotIn('storefrontChecks', manifest)
        self.assertEqual((self.output / 'snapshot.tar.gz.sha256').read_text(), f'{digest}  snapshot.tar.gz\n')
        self.assertNotIn(CANARY, json.dumps(manifest))
        self.assertNotIn('127.0.0.1', json.dumps(manifest))
        with tarfile.open(archive, 'r:gz') as snapshot:
            self.assertEqual(snapshot.getnames(), [file['path'] for file in manifest['files']])
            self.assertEqual(json.loads(read_tar_file(snapshot, 'magelens-snapshot.json')),
                             {name: manifest[name] for name in ('version', 'storeCode', 'phpVersion', 'targetPhp',
                                                               'storefrontReachability') if name in manifest})
            self.assertNotIn(CANARY.encode(), b''.join(read_tar_file(snapshot, path) for path in snapshot.getnames()))
            self.assertEqual(read_tar_file(snapshot, 'vendor/private/addon/registration.php'),
                             (self.root / 'vendor/private/addon/registration.php').read_bytes())
            self.assertIn('vendor/private/addon/Session/Manager.php', snapshot.getnames())
            self.assertEqual(snapshot.getmember('bin/magento').mode, 0o755)
            self.assertIn(b"'guest_checkout' => 0", read_tar_file(snapshot, 'app/etc/config.php'))
            self.assertIn(b"'Merchant_Addon' => 1", read_tar_file(snapshot, 'app/etc/config.php'))
            config = self.output / 'config.php'
            config.write_bytes(read_tar_file(snapshot, 'app/etc/config.php'))
            groups = subprocess.check_output([PHP, '-r', "echo json_encode((require $argv[1])['scopes']['groups']);",
                                              str(config)], cwd=self.root, text=True)
            self.assertEqual(json.loads(groups), [{'group_id': 0, 'code': None, 'name': '0'},
                                                  {'group_id': 1, 'code': 'main_website_store', 'name': 'main_website_store'}])
            for file in manifest['files']:
                self.assertEqual(hashlib.sha256(read_tar_file(snapshot, file['path'])).hexdigest(), file['sha256'])
        again = self.run_export()
        self.assertIn('already exists', again.stderr)
        self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), digest)

    def test_tar_round_trip_preserves_long_paths_and_normalizes_metadata(self):
        names, mapping = self.masking_inputs()
        path = f"lib/web/{'a' * 140}/{'b' * 140}/Acmeline-{'c' * 140}.js"
        source = self.put(path, '// Acmeline\n')
        source.chmod(0o751)
        empty_path = 'lib/web/empty.js'
        self.put(empty_path, '')
        result = self.mask_export(names, mapping)
        self.assertEqual(result.returncode, 0, result.stderr)
        alias = re.search(r'Rule 1 → ([A-Za-z0-9]+)', result.stdout)[1]
        archive = self.output / 'snapshot.tar.gz'
        with tarfile.open(archive, 'r:gz') as snapshot:
            member = snapshot.getmember(path.replace('Acmeline', alias))
            self.assertEqual((member.uid, member.gid, member.uname, member.gname), (0, 0, '', ''))
            self.assertEqual((member.mode, member.mtime), (0o755, 315532800))
            self.assertEqual(read_tar_file(snapshot, member), f'// {alias}\n'.encode())
            self.assertEqual(read_tar_file(snapshot, empty_path), b'')
        restored = self.root.parent / 'restored'
        result = self.restore('restore-snapshot', mapping, archive, restored)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((restored / path).read_bytes(), source.read_bytes())
        self.assertEqual((restored / path).stat().st_mode & 0o777, 0o700)
        self.assertEqual((restored / empty_path).read_bytes(), b'')

    def test_masked_export_uses_gzip_and_restores_source_and_zip_kit(self):
        names, mapping = self.masking_inputs()
        path = f"lib/web/{'a' * 140}/Acmeline-{'b' * 110}.js"
        self.put(path, '// Acmeline\n').chmod(0o755)
        self.put('lib/web/series.js', '/*\n' + '\n'.join(str(number ** 3) for number in range(4096)) + '\n*/\n')
        result = self.mask_export(names, mapping)
        self.assertEqual(result.returncode, 0, result.stderr)
        alias = re.search(r'Rule 1 → ([A-Za-z0-9]+)', result.stdout)[1]
        archive = self.output / 'snapshot.tar.gz'
        payload = archive.read_bytes()
        self.assertGreater(len(payload), 4096)
        digest = hashlib.sha256(payload).hexdigest()
        manifest = json.loads((self.output / 'manifest.json').read_text())
        self.assertIn(f'Review {archive}', result.stdout)
        self.assertIn('snapshot.tar.gz.sha256', result.stdout)
        self.assertEqual((self.output / 'snapshot.tar.gz.sha256').read_text(), f'{digest}  snapshot.tar.gz\n')
        self.assertEqual(manifest['format'], 'tar.gz')
        self.assertEqual(manifest['archiveBytes'], len(payload))
        self.assertEqual(manifest['archiveSha256'], digest)
        self.assertNotIn('tarSha256', manifest)
        self.assertFalse((self.output / 'snapshot.tar').exists())
        with tarfile.open(archive, 'r:gz') as snapshot:
            self.assertEqual(snapshot.getnames(), [file['path'] for file in manifest['files']])
            self.assertEqual(manifest['expandedBytes'], sum(member.size for member in snapshot))
            for entry, member in zip(manifest['files'], snapshot, strict=True):
                self.assertEqual((entry['mode'], entry['bytes']), (member.mode, member.size))
                self.assertEqual(entry['sha256'], hashlib.sha256(read_tar_file(snapshot, member)).hexdigest())
            executable = snapshot.getmember(path.replace('Acmeline', alias))
            self.assertEqual(executable.mode, 0o755)
            self.assertEqual(read_tar_file(snapshot, executable), f'// {alias}\n'.encode())
            kit = self.root.parent / 'kit.zip'
            with zipfile.ZipFile(kit, 'w') as bundle:
                bundle.writestr('magelens/manifest.json', json.dumps({'sourceSnapshotSha256': digest}))
                bundle.writestr('tests/badge.spec.js', f'// {alias}\n')
                for composer in ('composer.json', 'composer.lock'):
                    bundle.writestr(f'src/{composer}', read_tar_file(snapshot, composer))

        restored = self.root.parent / 'restored-source'
        result = self.restore('restore-snapshot', mapping, archive, restored)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((restored / path).read_text(), '// Acmeline\n')
        self.assertEqual((restored / path).stat().st_mode & 0o777, 0o700)
        restored_kit = self.root.parent / 'restored-kit'
        result = self.restore('restore-kit', mapping, archive, restored_kit, kit=kit)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((restored_kit / 'tests/badge.spec.js').read_text(), '// Acmeline\n')
        self.assertEqual(json.loads((restored_kit / 'magelens/manifest.json').read_text())['sourceSnapshotSha256'], digest)

        modified = self.root.parent / 'modified'
        # Change the gzip header without changing the decompressed bytes.
        modified.write_bytes(payload[:4] + bytes([payload[4] ^ 1]) + payload[5:])
        self.assertEqual(gzip.decompress(modified.read_bytes()), gzip.decompress(payload))
        rejected = self.root.parent / 'rejected'
        for mode, bundle in [('restore-snapshot', None), ('restore-kit', kit)]:
            result = self.restore(mode, mapping, modified, rejected, kit=bundle)
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn('does not match the authenticated recovery mapping', result.stderr)
            self.assertFalse(rejected.exists())

    def test_masking_large_stylesheet_under_memory_limit(self):
        names, mapping = self.masking_inputs()
        path = 'lib/web/banner.css'
        rule = '.Acmeline { width: 100%; padding: 1rem; }\n'
        contents = rule * (12_000_000 // len(rule))
        self.put(path, contents)
        options = ('-d', 'memory_limit=64M')
        result = self.mask_export(names, mapping, php_options=options)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        archive = self.output / 'snapshot.tar.gz'
        with tarfile.open(archive) as snapshot:
            self.assertNotIn(b'Acmeline', read_tar_file(snapshot, path))
        restored = self.root.parent / 'restored-css'
        result = self.restore('restore-snapshot', mapping, archive, restored, php_options=options)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((restored / path).read_text(), contents)

    def test_gzip_export_and_restore_with_large_entries_under_memory_limit(self):
        names, mapping = self.masking_inputs()
        max_file_bytes = 24_000_000  # SnapshotTar::MAX_FILE
        rule = '/* style fixture */ .banner-large { display: flex; padding: 1rem; }\n'
        repeats, padding = divmod(max_file_bytes, len(rule))
        contents = rule * repeats + ' ' * padding
        styles = {}
        for name in ('alpha', 'beta'):
            path = f'lib/web/{name}.css'
            self.put(path, contents)
            styles[path] = hashlib.sha256(contents.encode()).hexdigest()
        self.put('lib/web/name-badge.js', '// Acmeline\n')
        self.put('app/code/Acmeline/Badge/Label.php', "<?php function label(): string { return 'badge'; }")
        php_options = ('-d', 'memory_limit=64M')
        result = self.run_export(php_options=php_options)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        manifest = json.loads((self.output / 'manifest.json').read_text())
        self.assertEqual({entry['path']: (entry['bytes'], entry['sha256']) for entry in manifest['files']
                          if entry['path'] in styles},
                         {path: (max_file_bytes, digest) for path, digest in styles.items()})

        self.output = self.output.with_name('masked-export')
        result = self.run_export(extra=('--mask-names', str(names), str(mapping)), key='a1' * 32,
                                 php_options=php_options)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        archive = self.output / 'snapshot.tar.gz'
        restored = self.root.parent / 'restored-large'
        result = self.restore('restore-snapshot', mapping, archive, restored, php_options=php_options)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((restored / 'lib/web/name-badge.js').read_text(), '// Acmeline\n')
        for path, digest in styles.items():
            self.assertEqual(hashlib.sha256((restored / path).read_bytes()).hexdigest(), digest)
        self.assertEqual(list(self.root.parent.glob('.magelens-snapshot-*')), [])

        truncated = self.root.parent / 'truncated.tar.gz'
        truncated.write_bytes(archive.read_bytes()[:-1])
        broken_mapping = self.root.parent / 'truncated.recovery'
        self.seal_snapshot_digest(broken_mapping, hashlib.sha256(truncated.read_bytes()).hexdigest())
        rejected = self.root.parent / 'rejected-large'
        result = self.restore('restore-snapshot', broken_mapping, truncated, rejected, php_options=php_options)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('gzip stream is truncated', result.stderr)
        self.assertFalse(rejected.exists())
        self.assertEqual(list(self.root.parent.glob('.magelens-snapshot-*')), [])

    def test_gzip_restore_rejects_bad_streams_and_tar_with_matching_digest(self):
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = (self.output / 'snapshot.tar.gz').read_bytes()
        tar = gzip.decompress(payload)
        first_padding = 512 + int(tar[124:136].strip(b'\0 '), 8)
        self.assertNotEqual(first_padding % 512, 0)
        oversized = tarfile.TarInfo('lib/oversized.js')
        oversized.size = 24_000_001
        bad_inputs = {
            'truncated-gzip': (payload[:-1], 'gzip stream is truncated'),
            'bad-crc': (payload[:-8] + bytes([payload[-8] ^ 1]) + payload[-7:], 'gzip stream is corrupt'),
            'extra-member': (payload + gzip.compress(b''), 'gzip stream has trailing data'),
            'incomplete-tar': (gzip.compress(tar[:-512]), 'TAR is truncated'),
            'invalid-entry-padding': (
                gzip.compress(tar[:first_padding] + b'x' + tar[first_padding + 1:]), 'TAR contains invalid entry padding'
            ),
            'oversized-entry': (gzip.compress(oversized.tobuf()), 'TAR exceeds the supported bounds'),
        }
        source = self.root.parent / 'snapshot'
        kit = self.root.parent / 'kit.zip'
        mapping = self.root.parent / 'recovery.sealed'
        output = self.root.parent / 'rejected'
        for label, (archive, error) in bad_inputs.items():
            with self.subTest(label=label):
                source.write_bytes(archive)
                digest = hashlib.sha256(archive).hexdigest()
                self.seal_snapshot_digest(mapping, digest)
                with zipfile.ZipFile(kit, 'w') as bundle:
                    self.write_kit_manifest(bundle, source)
                    bundle.writestr('tests/badge.spec.js', '// fixture')
                for mode, bundle in [('restore-snapshot', None), ('restore-kit', kit)]:
                    result = self.restore(mode, mapping, source, output, kit=bundle)
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn(error, result.stderr)
                    self.assertFalse(output.exists())
                    self.assertEqual(list(self.root.parent.glob('.magelens-snapshot-*')), [])
                mapping.unlink()

    def test_storefront_checks_run_before_reading_configuration_or_copying(self):
        self.put('app/etc/config.php', '<?php throw new Exception();')
        self.server.pages['/product.html'] = (503, 'text/html', CANARY.encode())
        self.blocked(self.run_export(), 'pdp check failed (HTTP 503)')
        self.assertEqual(self.server.requests, ['/', '/product.html'])
        self.server.pages['/product.html'] = (200, 'text/html', b'<html>product</html>')
        self.server.pages['/category.html'] = (302, 'text/html', b'')
        self.blocked(self.run_export(), 'plp check failed (HTTP 302)')
        self.server.pages['/category.html'] = (200, 'application/json', b'{}')
        self.blocked(self.run_export(), 'plp check failed (HTTP 200)')
        self.server.pages['/category.html'] = (200, 'text/html', b'')
        self.blocked(self.run_export(), 'plp check failed (HTTP 200)')

    def test_selected_store_must_exist_and_be_active_in_exported_scopes(self):
        self.blocked(self.run_export(store='nonexistent_store'), 'selected store view is missing')
        self.blocked(self.run_export(store='inactive'), 'selected store view must be an active storefront')

    def test_records_only_pages_with_both_store_and_page_evidence(self):
        store = ('X-MageLens-Store-Code', 'default')
        self.server.evidence = {
            '/': [store, ('X-MageLens-Page-Type', 'homepage')],
            '/product.html': [store],
            '/category.html': [('X-MageLens-Page-Type', 'plp')],
        }
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = json.loads((self.output / 'manifest.json').read_text())
        self.assertEqual(manifest['storefrontReachability'], {'homepage': 200, 'pdp': 200, 'plp': 200})
        self.assertEqual(manifest['storefrontChecks'], {'homepage': {'storeCode': 'default', 'pageType': 'homepage'}})
        with tarfile.open(self.output / 'snapshot.tar.gz', 'r:gz') as snapshot:
            receipt = json.loads(read_tar_file(snapshot, 'magelens-snapshot.json'))
        self.assertEqual(receipt['storefrontChecks'], manifest['storefrontChecks'])

    def test_mismatched_store_page_or_ambiguous_evidence_blocks_export(self):
        store = ('X-MageLens-Store-Code', 'default')
        for headers in ([('X-MageLens-Store-Code', 'other_store')],
                        [store, ('X-MageLens-Page-Type', 'plp')],
                        [store, store, ('X-MageLens-Page-Type', 'pdp')]):
            with self.subTest(headers=headers):
                self.server.evidence['/product.html'] = headers
                self.blocked(self.run_export(), 'pdp response identified a different store or page type')

    def test_storefront_requires_the_same_credential_free_origin_and_distinct_paths(self):
        home, pdp, plp = self.urls()
        for urls in ([home, pdp, home], [home, pdp, plp.replace('127.0.0.1', 'localhost')],
                     [home, pdp + f'?token={CANARY}', plp], [home, home + '%2e/', plp]):
            with self.subTest(urls=urls):
                self.blocked(self.run_export(urls=urls), 'storefront' if '?' in urls[1] or '%2e' in urls[1] else 'same origin')
        self.assertEqual(self.server.requests, [])

    def test_configuration_is_data_and_uses_a_literal_subset(self):
        marker = self.root / 'executed'
        self.put('app/etc/config.php', f"<?php file_put_contents({str(marker)!r}, {CANARY!r}); return [];")
        self.blocked(self.run_export(), 'literal PHP return array')
        self.assertFalse(marker.exists())

    def test_store_group_code_must_be_a_valid_routing_value(self):
        config = self.root / 'app/etc/config.php'
        config.write_text(config.read_text().replace('main_website_store', 'invalid/store'))
        self.blocked(self.run_export(), 'invalid store group code')

    def test_blocks_embedded_composer_credentials(self):
        for path in ('composer.json', 'composer.lock', 'vendor/composer/installed.json', 'vendor/private/addon/composer.json'):
            target = self.root / path
            old = target.read_text() if target.exists() else None
            for data in ({'url': f'https://{CANARY}@packages.example.invalid/project'},
                         {'options': {'http': {'header': [f'Authorization: Bearer {CANARY}']}}}):
                if path.endswith('/installed.json'):
                    data['packages'] = json.loads(old)['packages']
                self.put(path, json.dumps(data))
                result = self.run_export()
                self.blocked(result, 'Review ')
                report_path = Path(re.search(r'Review (.+/findings\.json)\.', result.stderr)[1])
                findings = json.loads(report_path.read_text())['findings']
                self.assertTrue(any(finding['path'] == path and finding['rule'].startswith('composer-credential-')
                                    for finding in findings))
            if old is None:
                target.unlink()
            else:
                target.write_text(old)

    def test_composer_and_php_credentials_share_one_redacted_report(self):
        marker = 'ghp_' + 's1CvOq2HA8VlJfgwK4k8mLi56PtZ91EMSk2Y'
        self.put('composer.json', '{\n'
                 f'  "url": "https://{CANARY}@packages.example.invalid/project",\n'
                 f'  "pass\\u0077ord": "{CANARY}",\n'
                 '  "options": {\n'
                 f'    "header": ["Authorization: Bearer {CANARY}"]\n'
                 '  }\n}\n')
        self.put('vendor/private/addon/Settings.php', f'<?php\n// {marker}\n')
        result = self.run_export()
        self.blocked(result, 'Secret scanner blocked')
        report_path = Path(re.search(r'Review (.+/findings\.json)\.', result.stderr)[1])
        report = report_path.read_text()
        self.assertNotIn(CANARY, report)
        self.assertNotIn(marker, report + result.stderr)
        rows = {(row['path'], row['line'], row['rule']) for row in json.loads(report)['findings']}
        self.assertTrue({('composer.json', 2, 'composer-credential-url-or-header'),
                         ('composer.json', 3, 'composer-credential-field'),
                         ('composer.json', 5, 'composer-credential-field'),
                         ('vendor/private/addon/Settings.php', 2, 'github-pat')}.issubset(rows), rows)

    def test_blocks_scanned_source_even_with_customer_ignore_settings(self):
        marker = 'ghp_' + 's1CvOq2HA8VlJfgwK4k8mLi56PtZ91EMSk2Y'
        self.put('vendor/private/addon/secret.php', CANARY)  # Excluded before content is read.
        self.put('vendor/private/addon/.gitleaksignore', '*')
        path = self.put('vendor/private/addon/view/frontend/web/stock.svg', f'<svg><!-- {marker} gitleaks:allow --></svg>')
        result = self.run_export()
        self.blocked(result, 'Secret scanner blocked')
        self.assertNotIn(marker, result.stdout + result.stderr)
        path.unlink()
        self.put(f'vendor/private/addon/{marker}.php', '<?php')
        result = self.run_export()
        self.blocked(result, 'Secret scanner blocked')
        self.assertNotIn(marker, result.stderr)

    def test_blocks_low_entropy_credential_assignments(self):
        self.put('app/code/Merchant/Addon/Settings.php', "<?php return ['api_secret' => 'demo123'];")
        result = self.run_export()
        self.blocked(result, 'Possible credential')
        self.assertNotIn('demo123', result.stderr)

    def test_omits_non_runtime_artifacts_from_staging(self):
        excluded = ('app/code/Magefan/Blog/postman/rest_collection.json',
                    'app/code/Yireo/NextGenImages/renovate.json', 'vendor/firebase/php-jwt/README.md')
        for path in excluded:
            self.put(path, '<?php $api_secret = "fixture_example";')
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stderr)
        with tarfile.open(self.output / 'snapshot.tar.gz', 'r:gz') as archive:
            self.assertTrue(set(excluded).isdisjoint(archive.getnames()))
            self.assertNotIn('omissions.json', archive.getnames())
        manifest = json.loads((self.output / 'manifest.json').read_text())
        self.assertTrue(set(excluded).issubset({item['path'] for item in manifest['omissions']}))

    def test_runtime_credential_classes_are_preserved_and_scanned(self):
        directory = 'vendor/aws/aws-sdk-php/src/Credentials'
        self.put(f'{directory}/Credentials.php', '<?php namespace Aws\\Credentials; final class Credentials {}')
        self.put(f'{directory}/credentials.json', CANARY)
        self.put('pub/index.php', f"<?php require __DIR__ . '/../{directory}/Credentials.php'; "
                 "echo class_exists('Aws\\Credentials\\Credentials') ? 'ready' : 'missing';")
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stderr)
        restored = self.root.parent / 'restored'
        with tarfile.open(self.output / 'snapshot.tar.gz', 'r:gz') as archive:
            self.assertNotIn(f'{directory}/credentials.json', archive.getnames())
            archive.extractall(restored)
        self.assertEqual(subprocess.check_output([PHP, str(restored / 'pub/index.php')], text=True), 'ready')
        shutil.rmtree(self.output)
        self.put(f'{directory}/Credentials.php', "<?php $api_secret = 'runtime-secret';")
        self.blocked(self.run_export(), 'Possible credential')

    @unittest.skipUnless(UPSTREAM, 'Requires the pinned Mage-OS package fixture')
    def test_stock_dependency_exceptions_and_cli_artifacts(self):
        files = ['vendor/mage-os/framework/Config/ConfigOptionsListConstants.php',
                 'vendor/phpseclib/phpseclib/phpseclib/Crypt/Common/Formats/Keys/OpenSSH.php',
                 'vendor/deeplcom/deepl-php/src/TranslatorOptions.php']
        artifacts = ['vendor/n98/magerun2-dist/n98-magerun2']
        encoders = Path(UPSTREAM) / 'vendor/rosell-dk/webp-convert/src/Convert/Converters/Binaries'
        artifacts += [str(path.relative_to(UPSTREAM)) for path in encoders.glob('cwebp*') if path.is_file()]
        self.assertEqual(len(artifacts), 10)
        for path in [*files, *artifacts]:
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(Path(UPSTREAM) / path, target)
        launcher = 'vendor/bin/n98-magerun2'
        launcher_file = self.root / launcher
        launcher_file.parent.mkdir()
        launcher_file.symlink_to('../n98/magerun2-dist/n98-magerun2')
        readme = 'vendor/php-db/phpdb/README.md'
        self.put(readme, 'Package overview\n')
        doc = 'vendor/php-db/phpdb/docs/book/index.md'
        (self.root / doc).parent.mkdir(parents=True)
        (self.root / doc).symlink_to('../../README.md')
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stderr)
        with tarfile.open(self.output / 'snapshot.tar.gz', 'r:gz') as archive:
            self.assertTrue(set([*artifacts, launcher]).isdisjoint(archive.getnames()))
            self.assertEqual(read_tar_file(archive, doc), b'Package overview\n')
            for path in files:
                self.assertEqual(read_tar_file(archive, path), (Path(UPSTREAM) / path).read_bytes())
        shutil.rmtree(self.output)
        launcher_file.unlink()
        self.put(launcher, '<?php include __DIR__ . "/../n98/magerun2-dist/n98-magerun2";')
        (self.root / doc).unlink()
        external = self.root.parent / 'external.md'
        external.write_text(CANARY)
        (self.root / doc).symlink_to(external)
        self.blocked(self.run_export(), 'link, special file or indirect path')
        (self.root / doc).unlink()
        with (self.root / artifacts[0]).open('ab') as changed:
            changed.write(b'\x00')
        self.blocked(self.run_export(), 'Unsupported binary content')

    @unittest.skipUnless(UPSTREAM, 'Requires the pinned Mage-OS package fixture')
    def test_changed_reviewed_file_blocks_at_same_line_and_on_next_line(self):
        path = 'vendor/mage-os/framework/Config/ConfigOptionsListConstants.php'
        original = (Path(UPSTREAM) / path).read_text()
        constant = 'SODIUM_CRYPTO_AEAD_CHACHA20POLY1305_KEYBYTES'
        value = 'A7ZIQfe02Sg0MxLRu4uSGHRxy1Hg76mx'
        for changed in (original.replace(constant, f"'{value}'"),
                        original.replace(constant + ';', constant + f";\n    const API_KEY = '{value}';")):
            self.put(path, changed)
            result = self.run_export()
            self.blocked(result, 'Secret scanner blocked')
            report_path = re.search(r'Review (.+/findings\.json)\.', result.stderr)[1]
            findings = json.loads(Path(report_path).read_text())['findings']
            self.assertEqual({row['line'] for row in findings if row['rule'] == 'generic-api-key'},
                             {178, 179} if 'const API_KEY' in changed else {178})
            self.assertNotIn(value, result.stdout + result.stderr)

    def test_private_report_contains_every_finding_and_hides_sensitive_filenames(self):
        marker = 'ghp_' + 's1CvOq2HA8VlJfgwK4k8mLi56PtZ91EMSk2Y'
        paths = [f'app/code/Merchant/Addon/Runtime{i}.php' for i in range(12)]
        for path in paths:
            self.put(path, f'<?php\n// {marker}\n')
        key_path = 'app/code/Merchant/Addon/KeyMaterial.php'
        key = subprocess.check_output(['openssl', 'genpkey', '-algorithm', 'ED25519'], text=True)
        self.put(key_path, key)
        sensitive_path = f'app/code/Merchant/Addon/{marker}.php'
        self.put(sensitive_path, '<?php')
        result = self.run_export()
        self.blocked(result, 'Secret scanner blocked')
        report_path = Path(re.search(r'Review (.+/findings\.json)\.', result.stderr)[1])
        self.assertEqual(report_path.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(report_path.stat().st_mode & 0o777, 0o600)
        report = report_path.read_text()
        self.assertNotIn(marker, report + result.stderr + result.stdout)
        self.assertNotIn(key.splitlines()[1], report + result.stderr + result.stdout)
        diagnostics = json.loads(report)
        findings = diagnostics['findings']
        for path in paths:
            self.assertTrue(any(f.get('path') == path and f['line'] == 2 and f['rule'] == 'github-pat'
                                and f['pathSha256'] == hashlib.sha256(path.encode()).hexdigest() for f in findings), path)
        self.assertTrue(any(f.get('path') == key_path and f['rule'] == 'private-key' for f in findings))
        self.assertTrue(any(f['pathSha256'] == hashlib.sha256(sensitive_path.encode()).hexdigest()
                            and 'path' not in f for f in findings))
        lookup = report_path.with_name(diagnostics['privateFilenameLookup'])
        self.assertEqual(lookup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(lookup.read_text()), {hashlib.sha256(sensitive_path.encode()).hexdigest(): sensitive_path})

    def test_links_and_opaque_files_fail_without_an_export(self):
        outside = self.root.parent / 'outside'
        outside.write_text(CANARY)
        candidate = self.root / 'vendor/private/addon/leak.php'
        candidate.symlink_to(outside)
        self.blocked(self.run_export(), 'link, special file or indirect path')
        candidate.unlink()
        os.link(outside, candidate)
        self.blocked(self.run_export(), 'link, special file or indirect path')
        candidate.unlink()
        candidate.write_bytes(b'\x00\xff' + CANARY.encode())
        self.blocked(self.run_export(), 'Unsupported binary content')

    def test_missing_installed_package_blocks_export(self):
        shutil.rmtree(self.root / 'vendor/private/addon')
        self.put('vendor/private/addon/tests/registration.php', '<?php')
        self.blocked(self.run_export(), 'Composer package has no staged files')
        metadata = self.root / 'vendor/composer/installed.json'
        packages = json.loads(metadata.read_text())['packages']
        for change in ([packages[0]], [packages[0], {**packages[1], 'version': '1.0.1'}]):
            self.put('vendor/composer/installed.json', json.dumps({'packages': change}))
            self.blocked(self.run_export(), 'do not match the production package versions')

    def test_missing_and_excluded_eager_files_block_export(self):
        target = self.root / 'vendor/private/addon/registration.php'
        target.unlink()
        digest = hashlib.sha256(b'vendor/private/addon/registration.php').hexdigest()
        self.blocked(self.run_export(), f'eager autoload file is missing from the snapshot (path SHA-256 {digest})')
        self.put('vendor/private/addon/tests/registration.php', '<?php')
        for name in ('composer.lock', 'vendor/composer/installed.json'):
            path = self.root / name
            data = json.loads(path.read_text())
            data['packages'][1]['autoload']['files'] = ['tests/registration.php']
            path.write_text(json.dumps(data))
        digest = hashlib.sha256(b'vendor/private/addon/tests/registration.php').hexdigest()
        self.blocked(self.run_export(), f'eager autoload file is missing from the snapshot (path SHA-256 {digest})')

    def test_generated_static_map_is_checked_against_staged_files_and_generated_map(self):
        path = self.root / 'vendor/composer/autoload_static.php'
        original = path.read_text()
        path.write_text(original.replace('/private/addon/registration.php', '/private/addon/absent.php'))
        self.blocked(self.run_export(), 'eager autoload file is missing from the snapshot')
        path.write_text(original.replace('/private/addon/registration.php', '/private/addon/Session/Manager.php'))
        self.blocked(self.run_export(), 'Generated Composer eager autoload maps disagree')

    def php_report(self, result, blocked):
        if blocked:
            self.blocked(result, 'PHP compatibility blocked the snapshot')
            self.assertNotIn('.sha256', result.stdout)
            directory, = self.output.parent.glob('export.php-compatibility-*')
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
            directory = self.output
        report = directory / 'php-compatibility.json'
        self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual(report.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(str(self.root), report.read_text())
        self.assertNotIn(CANARY, report.read_text())
        return json.loads(report.read_text())

    def test_php_compatibility_blocks_all_three_deprecations_when_lint_exits_zero(self):
        module = 'app/code/Merchant/Mail'
        paths = [
            self.put(f'{module}/Sender.php', '<?php class Sender { function __construct(stdClass $manager = null) {} }'),
            self.put(f'{module}/Resolvers.php', '<?php function first(array $args = null) {}\n'
                                                'function second(array $context = null) {}'),
        ]
        lint = subprocess.run([PHP, '-d', 'error_reporting=-1', '-d', 'display_errors=stderr',
                               '-d', 'log_errors=0', '-l', *paths], capture_output=True, text=True)
        self.assertEqual(lint.returncode, 0, lint.stdout + lint.stderr)
        if subprocess.check_output([PHP, '-r', 'echo (int) (PHP_VERSION_ID >= 80400);'], text=True) == '1':
            self.assertEqual((lint.stdout + lint.stderr).count('as nullable is deprecated'), 3)
        result = self.run_export(environment={'MAGELENS_SNAPSHOT_TARGET_PHP': '8.4.28'})
        report = self.php_report(result, blocked=True)
        self.assertEqual(self.server.requests, ['/', '/product.html', '/category.html'])
        self.assertEqual(report['targetPhp'], '8.4.28')
        self.assertEqual(report['targetPhpSource'], 'MAGELENS_SNAPSHOT_TARGET_PHP')
        findings = report['findings']
        if report['source']['unverified']:
            self.assertFalse(PHAR)
            self.assertEqual([f['severity'] for f in findings if f['rule'] == 'target-lint-unavailable'], ['blocker'])
            findings = [f for f in findings if f['rule'] != 'target-lint-unavailable']
        self.assertCountEqual([(f['rule'], f['parameter'], f['severity']) for f in findings],
                              [('implicit-nullable', '$context', 'blocker'),
                               ('implicit-nullable', '$args', 'blocker'),
                               ('implicit-nullable', '$manager', 'blocker')])

    @unittest.skipUnless(PHAR, 'Requires the bundled PHP linters')
    def test_php_compatibility_reports_each_minor_and_round_trips_pipe_for_an_explicit_target(self):
        path = self.put('app/code/Acmeline/Addon/Pipe.php',
                        '<?php function formatAcmeline($value) { return $value |> trim(...); }')
        result = self.run_export(environment={'MAGELENS_SNAPSHOT_TARGET_PHP': '8.4.28'})
        report = self.php_report(result, blocked=True)
        versions = report['source']['versions']
        self.assertEqual({minor: row['status'] for minor, row in versions.items()},
                         {'8.3': 'failed', '8.4': 'failed', '8.5': 'passed', '8.6': 'passed'})
        for minor, row in versions.items():
            self.assertTrue(row['lintPhp'].startswith(minor + '.'))
            self.assertEqual(row['linted'], 1)
        self.assertTrue(any(f['path'] == str(path.relative_to(self.root)) and f['rule'] == 'php-syntax'
                            and f['line'] == 1 for f in report['findings']))

        result = self.run_export(environment={'MAGELENS_SNAPSHOT_TARGET_PHP': '8.5.13'})
        report = self.php_report(result, blocked=False)
        self.assertEqual(report['source']['versions']['8.4']['status'], 'failed')
        self.assertEqual(report['source']['versions']['8.5']['status'], 'passed')
        self.assertTrue((self.output / 'snapshot.tar.gz.sha256').is_file())

        self.output = self.output.with_name('masked-export')
        names, mapping = self.masking_inputs()
        target = {'MAGELENS_SNAPSHOT_TARGET_PHP': '8.5.13'}
        result = self.run_export(extra=('--preview-names', str(names)), key='a1' * 32, environment=target)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.output.exists())
        result = self.mask_export(names, mapping, environment=target)
        report = self.php_report(result, blocked=False)
        self.assertEqual(report['source']['versions']['8.5']['status'], 'passed')
        self.assertTrue(mapping.is_file())
        with tarfile.open(self.output / 'snapshot.tar.gz', 'r:gz') as archive:
            masked, = [name for name in archive.getnames() if name.endswith('/Pipe.php')]
            self.assertNotIn('Acmeline', masked)
            body = read_tar_file(archive, masked)
            self.assertNotIn(b'Acmeline', body)
            receipt = json.loads(read_tar_file(archive, 'magelens-snapshot.json'))
            self.assertEqual(receipt.get('targetPhp', receipt['phpVersion']), '8.5.13')
        snapshot = self.output / 'snapshot.tar.gz'
        restored = self.root.parent / 'restored'
        result = self.restore('restore-snapshot', mapping, snapshot, restored)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((restored / path.relative_to(self.root)).read_bytes(), path.read_bytes())
        kit = self.root.parent / 'kit.zip'
        for invalid in (False, True):
            with zipfile.ZipFile(kit, 'w') as bundle:
                self.write_kit_manifest(bundle, snapshot)
                bundle.writestr('src/' + masked, body + (b' function {' if invalid else b''))
            output = self.root.parent / f'kit-{invalid}'
            result = self.restore('restore-kit', mapping, snapshot, output, kit)
            if invalid:
                self.assertIn('invalid source syntax', result.stderr)
                self.assertFalse(output.exists())
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((output / 'src' / path.relative_to(self.root)).read_bytes(), path.read_bytes())

    @unittest.skipUnless(PHAR, 'Requires the bundled PHP linters')
    def test_php_compatibility_non_target_fatal_is_a_warning(self):
        self.put('app/code/Merchant/Addon/Compat.php', '<?php function array_first() {}')
        result = self.run_export(environment={'MAGELENS_SNAPSHOT_TARGET_PHP': '8.4.28'})
        report = self.php_report(result, blocked=False)
        finding, = report['findings']
        self.assertEqual((finding['rule'], finding['phpVersions'], finding['severity']),
                         ('php-compile-error', ['8.5', '8.6'], 'warning'))

    def test_php_compatibility_defaults_to_hosted_generation_release(self):
        self.put('app/code/Merchant/Mail/Sender.php',
                 '<?php class Sender { function __construct(stdClass $manager = null) {} }')
        result = self.run_export(environment={'MAGELENS_SNAPSHOT_TARGET_PHP': ''})
        report = self.php_report(result, blocked=True)
        self.assertEqual(report['targetPhp'], '8.4.28')
        self.assertEqual(report['targetPhpSource'], 'MageLens v1.10.0')
        self.assertEqual(report['platform']['profile']['release'], report['targetPhpSource'])
        self.assertTrue(any(f['rule'] == 'implicit-nullable' and f['severity'] == 'blocker'
                            and '8.4' in f['phpVersions'] for f in report['findings']))

    @unittest.skipUnless(PHAR, 'Requires the bundled PHP linters')
    def test_legacy_recovery_uses_the_reviewed_snapshot_php_for_both_restore_modes(self):
        archive = self.root.parent / 'legacy.tar.gz'
        mapping = self.root.parent / 'legacy.recovery'
        kit = self.root.parent / 'kit.zip'
        path = 'app/code/Aaaaaaaa/Addon/Pipe.php'
        masked = b'<?php function formatAaaaaaaa($value) { return $value |> trim(...); }'
        receipt = json.dumps({'version': 2, 'storeCode': 'default', 'phpVersion': '8.5.13-1ubuntu1'}).encode()
        with tarfile.open(archive, 'w:gz', format=tarfile.USTAR_FORMAT) as snapshot:
            for name, body in [(path, masked), ('magelens-snapshot.json', receipt)]:
                entry = tarfile.TarInfo(name)
                entry.size = len(body)
                snapshot.addfile(entry, io.BytesIO(body))

        # Construct the original v1 recovery format without a targetPhp field.
        subprocess.run([PHP, '-r', r'''
            $body = json_encode(['version' => 1, 'snapshotSha256' => hash_file('sha256', $argv[1]),
                'rules' => [['name' => 'Acmeline', 'alias' => 'Aaaaaaaa']], 'composerLockContentHash' => null]);
            $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
            file_put_contents($argv[2], "SecureDelegate name mapping v1\n" . $nonce .
                sodium_crypto_secretbox($body, $nonce, hex2bin(str_repeat('a1', 32))));
        ''', str(archive), str(mapping)], check=True)
        with zipfile.ZipFile(kit, 'w') as bundle:
            self.write_kit_manifest(bundle, archive)
            bundle.writestr('src/' + path, masked)
            bundle.writestr('magelens-snapshot.json', '{"phpVersion":"8.4.28"}')

        for mode, bundle, prefix in [('restore-snapshot', None, ''), ('restore-kit', kit, 'src/')]:
            with self.subTest(mode=mode):
                output = self.root.parent / mode
                result = self.restore(mode, mapping, archive, output, kit=bundle)
                self.assertEqual(result.returncode, 0, result.stderr)
                restored = output / prefix / path.replace('Aaaaaaaa', 'Acmeline')
                self.assertEqual(restored.read_bytes(), masked.replace(b'Aaaaaaaa', b'Acmeline'))

    @unittest.skipUnless(PHAR, 'Requires the bundled PHP linters')
    def test_php_compatibility_checks_masked_templates_on_every_minor(self):
        names, mapping = self.masking_inputs()
        self.put('app/design/frontend/Acmeline/theme/page.phtml', '<?php echo "Acmeline" |> trim(...);')
        result = self.mask_export(names, mapping, environment={'MAGELENS_SNAPSHOT_TARGET_PHP': '8.5.13'})
        report = self.php_report(result, blocked=False)
        self.assertEqual(report['source']['files'], 1)
        versions = report['source']['versions']
        self.assertEqual({minor: row['linted'] for minor, row in versions.items()},
                         {'8.3': 1, '8.4': 1, '8.5': 1, '8.6': 1})
        self.assertEqual({minor: row['status'] for minor, row in versions.items()},
                         {'8.3': 'failed', '8.4': 'failed', '8.5': 'passed', '8.6': 'passed'})
        finding, = report['findings']
        self.assertEqual((finding['rule'], finding['phpVersions'], finding['severity']),
                         ('php-syntax', ['8.3', '8.4'], 'warning'))
        self.assertNotIn('Acmeline', finding['path'])

    @unittest.skipUnless(PHAR, 'Requires the bundled PHP linters')
    def test_php_compatibility_masked_syntax_failure_keeps_all_findings(self):
        names, mapping = self.masking_inputs()
        self.put('app/design/frontend/Acmeline/theme/page.phtml', '<?php echo "Acmeline" |> trim(...);')
        self.put('app/code/Acmeline/Mail/Sender.php',
                 '<?php class Sender { function __construct(stdClass $manager = null) {} }')
        path = self.root / 'composer.json'
        path.write_text(json.dumps({**json.loads(path.read_text()), 'conflict': {'php': '8.4.28'}}))
        result = self.mask_export(names, mapping, environment={'MAGELENS_SNAPSHOT_TARGET_PHP': '8.4.28'})
        report = self.php_report(result, blocked=True)
        self.assertFalse(mapping.exists())
        self.assertNotIn('Acmeline', json.dumps(report))
        blockers = {f['rule']: f for f in report['findings'] if f['severity'] == 'blocker'}
        self.assertEqual(set(blockers), {'php-syntax', 'implicit-nullable', 'platform-conflict'})
        self.assertTrue(blockers['php-syntax']['path'].endswith('/theme/page.phtml'))
        self.assertEqual(blockers['php-syntax']['line'], 1)
        self.assertEqual(report['source']['versions']['8.4']['linted'], 2)

    def test_php_compatibility_masked_template_requires_exact_target_linter(self):
        names, mapping = self.masking_inputs()
        self.put('app/design/frontend/Merchant/theme/page.phtml', '<?php echo "Acmeline";')
        result = self.mask_export(names, mapping, environment={'MAGELENS_SNAPSHOT_TARGET_PHP': '8.4.999'})
        report = self.php_report(result, blocked=True)
        self.assertFalse(mapping.exists())
        self.assertEqual([f['rule'] for f in report['findings']], ['target-lint-unavailable'])

    def test_php_compatibility_unknown_target_allows_unsampled_patches(self):
        path = self.root / 'composer.json'
        root = json.loads(path.read_text())
        for requirement, conflict in [('8.4.27', {}), ('>8.4.24 <8.4.28 || 8.5.13', {'php-ipv6': '8.5.* || 8.4.25'}),
                                      ('^8.3', {'php-64bit': '<8.6.1'})]:
            with self.subTest(requirement=requirement):
                path.write_text(json.dumps({**root, 'require': {'php': requirement}, 'conflict': conflict}))
                report = self.php_report(self.run_export(environment={
                    'MAGELENS_SNAPSHOT_TARGET_PHP': 'unknown',
                }), blocked=False)
                self.assertIsNone(report['targetPhp'])
                self.assertFalse(any(f['severity'] == 'blocker' for f in report['findings']))
                shutil.rmtree(self.output)

    def test_php_compatibility_can_explicitly_select_exact_client_release(self):
        php = subprocess.check_output([PHP, '-r', 'echo PHP_VERSION;'], text=True)
        release = re.match(r'[0-9]+\.[0-9]+\.[0-9]+', php)[0]
        minor = release.rsplit('.', 1)[0]
        self.put('app/code/Merchant/Addon/Test.php', '<?php function test() {}')
        path = self.root / 'composer.json'
        path.write_text(json.dumps({**json.loads(path.read_text()), 'require': {'php': '=' + release}}))
        result = self.run_export(environment={'MAGELENS_SNAPSHOT_TARGET_PHP': release})
        report = self.php_report(result, blocked=False)
        self.assertEqual(report['targetPhp'], release)
        self.assertEqual(report['targetPhpSource'], 'MAGELENS_SNAPSHOT_TARGET_PHP')
        self.assertEqual(report['source']['versions'][minor]['lintPhp'], php)
        self.assertEqual(report['platform']['versions'][minor]['php'], release)
        self.assertFalse(report['source']['unverified'])
        self.assertEqual({f['phpVersions'][0] for f in report['findings'] if f['severity'] == 'warning'},
                         {'8.3', '8.4', '8.5', '8.6'} - {minor})
        with tarfile.open(self.output / 'snapshot.tar.gz') as archive:
            receipt = json.loads(read_tar_file(archive, 'magelens-snapshot.json'))
            self.assertEqual(receipt['phpVersion'], php)
            self.assertEqual(receipt.get('targetPhp', php), release)

    @unittest.skipUnless(PHAR, 'Requires the bundled PHP linters')
    def test_php_compatibility_rejects_substituting_a_different_patch(self):
        self.put('app/code/Merchant/Addon/Test.php', '<?php function test() {}')
        path = self.root / 'composer.json'
        path.write_text(json.dumps({**json.loads(path.read_text()), 'require': {'php': '8.4.999'}}))
        report = self.php_report(self.run_export(environment={'MAGELENS_SNAPSHOT_TARGET_PHP': '8.4.999'}), blocked=True)
        self.assertEqual(report['platform']['versions']['8.4']['status'], 'passed')
        self.assertEqual(report['platform']['versions']['8.4']['php'], '8.4.999')
        self.assertTrue(report['source']['unverified'])
        self.assertEqual(report['source']['versions']['8.4']['status'], 'unverified')
        self.assertEqual([f['rule'] for f in report['findings'] if f['severity'] == 'blocker'], ['target-lint-unavailable'])

    def test_php_compatibility_partial_inventory_replaces_all_defaults(self):
        path = self.root / 'composer.json'
        path.write_text(json.dumps({**json.loads(path.read_text()),
                                    'require': {'ext-json': '*', 'ext-mongodb': '*', 'ext-curl': '*'}}))
        for inventory in ({}, {'curl': True}):
            result = self.run_export(environment={'MAGELENS_SNAPSHOT_TARGET_PHP': '',
                                                   'MAGELENS_SNAPSHOT_TARGET_EXTENSIONS': json.dumps(inventory)})
            report = self.php_report(result, blocked=False)
            self.assertFalse(report['platform']['completeExtensionInventory'])
            self.assertEqual({f['platform'] for f in report['findings'] if f['severity'] == 'unverified'},
                             {'ext-json', 'ext-mongodb'} | (set() if inventory else {'ext-curl'}))
            shutil.rmtree(self.output)

    def test_php_compatibility_classifies_compile_warnings_and_deprecations(self):
        module = 'app/code/Merchant/Addon'
        self.put(f'{module}/Interpolation.php', '<?php function render($name) { return "${name}"; }')
        self.put(f'{module}/Order.php', '<?php function ordered(?array $args = null, string $template) {}')
        self.put(f'{module}/Switch.php', '<?php foreach ([] as $x) { switch ($x) { default: continue; } }')
        result = self.run_export()
        report = self.php_report(result, blocked=True)
        self.assertEqual({(f['rule'], f['severity']) for f in report['findings']},
                         {('deprecated-string-interpolation', 'blocker'), ('magento-compile-warning', 'blocker'),
                          ('optional-before-required', 'blocker')})
        interpolation = next(f for f in report['findings'] if f['rule'] == 'deprecated-string-interpolation')
        self.assertIn('{$name}', interpolation['correction'])
        if PHAR:
            self.assertEqual(interpolation['phpVersions'], ['8.3', '8.4', '8.5', '8.6'])

    def test_php_compatibility_detects_fully_qualified_null_default(self):
        self.put('app/code/Merchant/Addon/Resolver.php', r'<?php function resolve(array $args = (\NuLl)) {}')
        for target, standalone in [('8.4.28', False), ('9.0.0', True)]:
            with self.subTest(target=target):
                result = self.run_export(standalone=standalone, environment={'MAGELENS_SNAPSHOT_TARGET_PHP': target})
                report = self.php_report(result, blocked=True)
                self.assertTrue(any(f['rule'] == 'implicit-nullable' and f.get('parameter') == '$args'
                                    for f in report['findings']))
                if standalone:
                    self.assertEqual(report['source']['versions']['9.0']['coverage'], 'static-nullability')
                shutil.rmtree(next(self.output.parent.glob('export.php-compatibility-*')))

    def test_php_compatibility_blocks_staged_files_and_never_executes_them(self):
        module = 'app/code/Acmeline/Addon'
        marker = self.root / 'executed'
        self.put(f'{module}/Mail.php', f"""<?php
file_put_contents({str(marker)!r}, 'executed');
class Mail {{
    public function __construct(stdClass $manager = null) {{}}
}}
""")
        self.put(f'{module}/Resolver.phtml', """<?php
function first(#[SensitiveParameter] array &$args = NULL) {}
$second = fn (array $context = null) => $context;
""")
        self.put(f'{module}/Ordered.php', '<?php function ordered(array $args = null, string $template) {}')
        self.put(f'{module}/ZBroken.php', f'<?php if ({CANARY} ) {{ function ( }}')
        self.put(f'{module}/ZZBroken.php', '<?php function {')
        target = {'MAGELENS_SNAPSHOT_TARGET_PHP': '8.4.28'}
        php_version = subprocess.check_output([PHP, '-r', 'echo PHP_VERSION;'], text=True)
        for masked in (False, True):
            with self.subTest(masked=masked):
                if masked:
                    names, mapping = self.masking_inputs()
                    extra = ('--mask-names', str(names), str(mapping))
                else:
                    extra = ()
                self.server.requests.clear()
                result = self.run_export(extra=extra, key='a1' * 32 if masked else None, environment=target)
                report = self.php_report(result, blocked=True)
                self.assertEqual(self.server.requests, ['/', '/product.html', '/category.html'])
                self.assertEqual(report['exporterPhp'], php_version)
                self.assertEqual(report['targetPhp'], '8.4.28')
                versions = report['source']['versions']
                if PHAR:
                    self.assertEqual(versions['8.4']['lintPhp'], '8.4.28')
                    self.assertEqual(versions['8.4']['coverage'], 'native')
                    self.assertEqual(report['source']['unverified'], [])
                else:
                    self.assertEqual(versions['.'.join(php_version.split('.')[:2])]['lintPhp'], php_version)
                    if versions['8.4']['lintPhp'] != '8.4.28':
                        self.assertTrue(report['source']['unverified'])
                nullable = [f for f in report['findings'] if f['rule'] == 'implicit-nullable']
                self.assertEqual({(Path(f['path']).name, f['line'], f['parameter']) for f in nullable},
                                 {('Mail.php', 4, '$manager'), ('Resolver.phtml', 2, '$args'),
                                  ('Resolver.phtml', 3, '$context'), ('Ordered.php', 1, '$args')})
                ordered = next(f for f in nullable if f['path'].endswith('/Ordered.php'))
                self.assertIn('required', ordered['correction'])
                syntax = [f for f in report['findings'] if f['rule'] == 'php-syntax']
                self.assertEqual({Path(f['path']).name for f in syntax}, {'ZBroken.php', 'ZZBroken.php'})
                if masked:
                    self.assertFalse(mapping.exists())
                    self.assertTrue(all('Acmeline' not in f['path'] for f in nullable + syntax))
                self.assertFalse(marker.exists())
                shutil.rmtree(next(self.output.parent.glob('export.php-compatibility-*')))

        self.put(f'{module}/Mail.php', f"<?php file_put_contents({str(marker)!r}, 'executed'); "
                                         "function mailer(?stdClass $manager = null) {}")
        self.put(f'{module}/Resolver.phtml', '<?php function resolve(array|null $args = null) {}')
        self.put(f'{module}/Ordered.php', '<?php function ordered(string $template, ?array $args = null) {}')
        self.put(f'{module}/ZBroken.php', '<?php function clean() {}')
        self.put(f'{module}/ZZBroken.php', '<?php function untyped($value = null, mixed $config = null) {}\n'
                                          'class Clean { function list((Countable&Iterator)|null $value = null) {} }')
        if not PHAR and versions['8.4']['lintPhp'] != '8.4.28':
            # A standalone checkout may only have the running PHP CLI.
            target = {'MAGELENS_SNAPSHOT_TARGET_PHP': re.match(r'[0-9]+\.[0-9]+\.[0-9]+', php_version)[0]}
        for masked in (False, True):
            with self.subTest(corrected=True, masked=masked):
                result = self.mask_export(names, mapping, environment=target) if masked else self.run_export(environment=target)
                report = self.php_report(result, blocked=False)
                self.assertEqual(report['findings'], [])
                self.assertFalse(marker.exists())
                with tarfile.open(self.output / 'snapshot.tar.gz', 'r:gz') as archive:
                    self.assertNotIn('php-compatibility.json', archive.getnames())
                    receipt = json.loads(read_tar_file(archive, 'magelens-snapshot.json'))
                    self.assertEqual(receipt.get('targetPhp', receipt['phpVersion']), report['targetPhp'])
                    if masked:
                        self.assertTrue(mapping.exists())
                        self.assertFalse(any('Acmeline' in f for f in archive.getnames()))
                self.assertTrue((self.output / 'snapshot.tar.gz.sha256').is_file())
                shutil.rmtree(self.output)

    def test_php_compatibility_uses_the_bundled_target_extension_versions(self):
        path = self.root / 'composer.json'
        manifest = json.loads(path.read_text())
        manifest['require'] = {'php': '~8.4.0', 'ext-intl': '^8.4', 'ext-json': '*',
                               'ext-curl': '^99.0', 'ext-mongodb': '*', 'composer-runtime-api': '^2.2'}
        path.write_text(json.dumps(manifest))
        report = self.php_report(self.run_export(environment={
            'MAGELENS_SNAPSHOT_TARGET_PHP': '8.4.28', 'MAGELENS_SNAPSHOT_TARGET_EXTENSIONS': '',
        }), blocked=True)
        self.assertEqual(report['source']['files'], 0)
        self.assertEqual({row['status'] for row in report['source']['versions'].values()}, {'not-required'})
        self.assertEqual(report['platform']['checked'], 6)
        self.assertEqual(report['platform']['unverified'], 0)
        self.assertEqual(report['platform']['profile']['architecture'], 'linux/amd64')
        self.assertEqual({(f['platform'], f['severity']) for f in report['findings']},
                         {('ext-curl', 'blocker'), ('ext-mongodb', 'blocker'), ('php', 'warning')})
        self.assertEqual([f['phpVersions'] for f in report['findings'] if f['platform'] == 'php'],
                         [['8.3'], ['8.5'], ['8.6']])
        self.assertEqual({v: row['status'] for v, row in report['platform']['versions'].items()},
                         {'8.3': 'failed', '8.4': 'passed', '8.5': 'failed', '8.6': 'failed'})

    def test_php_compatibility_blocks_missing_extension_without_other_failures(self):
        path = self.root / 'composer.json'
        manifest = json.loads(path.read_text())
        manifest['require'] = {'ext-mongodb': '*'}
        path.write_text(json.dumps(manifest))
        report = self.php_report(self.run_export(environment={
            'MAGELENS_SNAPSHOT_TARGET_PHP': '8.4.28', 'MAGELENS_SNAPSHOT_TARGET_EXTENSIONS': '',
        }), blocked=True)
        finding, = report['findings']
        self.assertEqual((finding['platform'], finding['severity'], finding['available']),
                         ('ext-mongodb', 'blocker', False))

    def test_php_compatibility_checks_root_and_locked_production_platform(self):
        root_path = self.root / 'composer.json'
        manifest = json.loads(root_path.read_text())
        manifest['require'] = {'php': '~8.3.0 || ^9.0', 'ext-json': '*', 'ext-intl': '>=1.2',
                               'ext-curl': '*', 'ext-filter': '*'}
        manifest['config'] = {'platform': {'php': '9.0.0', 'ext-intl': '1.2.3'}}
        manifest['require-dev'] = {'ext-testdev': '*'}
        root_path.write_text(json.dumps(manifest))
        lock_path = self.root / 'composer.lock'
        lock = json.loads(lock_path.read_text())
        lock['platform'] = {'php': '~8.3.0 || ^9.0'}
        lock['packages'][1]['require'] = {'php': '8.4.*', 'ext-imagick': '*', 'ext-mbstring': '*'}
        lock['packages'][1]['conflict'] = {'php': '8.4.28 || 8.6.*'}
        lock['packages'][1]['provide'] = {'ext-mbstring': '*'}
        lock['packages-dev'] = [{'name': 'private/dev', 'require': {'php': '^5', 'ext-testdev': '*'}}]
        lock_path.write_text(json.dumps(lock))
        result = self.run_export(environment={
            'MAGELENS_SNAPSHOT_TARGET_PHP': '8.4.28',
            'MAGELENS_SNAPSHOT_TARGET_EXTENSIONS': json.dumps({
                'json': True, 'intl': '1.0.0', 'curl': True, 'imagick': False, 'mbstring': False,
            }),
        })
        report = self.php_report(result, blocked=True)
        self.assertEqual([(f['phpVersions'], f['severity']) for f in report['findings']
                          if f['rule'] == 'platform-conflict'], [(['8.4'], 'blocker'), (['8.6'], 'warning')])
        blockers = [f for f in report['findings'] if f['severity'] == 'blocker']
        self.assertEqual({(f['path'], f['platform'], f.get('package'), f['rule']) for f in blockers},
                         {('composer.json', 'php', None, 'platform-requirement'),
                          ('composer.lock', 'php', None, 'platform-requirement'),
                          ('composer.lock', 'php', 'private/addon', 'platform-conflict'),
                          ('composer.json', 'ext-intl', None, 'platform-requirement'),
                          ('composer.lock', 'ext-imagick', 'private/addon', 'platform-requirement')})
        self.assertEqual({f['platform'] for f in report['findings'] if f['severity'] == 'unverified'}, {'ext-filter'})

    def test_php_compatibility_unknown_target_blocks_when_no_release_satisfies_composer(self):
        path = self.root / 'composer.json'
        root = json.loads(path.read_text())
        for requirement, conflict in [('<8.3', {}), ('>=8.5', {'php-64bit': '>=8.5'}),
                                      ('>8.4.25 <8.4.26', {}), ('8.4.27 || 8.6.1', {'php-ipv6': '8.4.* || >8.6.0'})]:
            with self.subTest(requirement=requirement):
                path.write_text(json.dumps({**root, 'require': {'php': requirement}, 'conflict': conflict}))
                report = self.php_report(self.run_export(environment={
                    'MAGELENS_SNAPSHOT_TARGET_PHP': 'unknown',
                }), blocked=True)
                self.assertEqual({row['status'] for row in report['platform']['versions'].values()}, {'failed'})
                self.assertEqual({f['phpVersions'][0] for f in report['findings'] if f['severity'] == 'blocker'},
                                 {'8.3', '8.4', '8.5', '8.6'})
                shutil.rmtree(next(self.output.parent.glob('export.php-compatibility-*')))

    def test_php_compatibility_reports_unknown_target_with_a_viable_release(self):
        path = self.root / 'composer.json'
        path.write_text(json.dumps({**json.loads(path.read_text()), 'require': {'php': '~8.4.0', 'ext-json': '*'}}))
        report = self.php_report(self.run_export(environment={
            'MAGELENS_SNAPSHOT_TARGET_PHP': 'unknown', 'MAGELENS_SNAPSHOT_TARGET_EXTENSIONS': '',
        }), blocked=False)
        self.assertIsNone(report['targetPhp'])
        self.assertTrue(report['source']['unverified'])
        self.assertEqual({f['platform'] for f in report['findings']}, {'php', 'ext-json'})
        self.assertTrue(all(f['severity'] == ('warning' if f['platform'] == 'php' else 'unverified')
                            for f in report['findings']))

    def test_php_compatibility_checks_php_features_on_each_release(self):
        path = self.root / 'composer.json'
        path.write_text(json.dumps({**json.loads(path.read_text()),
                                    'require': {'php': '^8.3', 'php-64bit': '~8.4.0'}}))
        lock = self.root / 'composer.lock'
        metadata = json.loads(lock.read_text())
        metadata['packages'][1]['conflict'] = {'php-ipv6': '8.6.*', 'php-zts': '*', 'php-debug': '*'}
        lock.write_text(json.dumps(metadata))
        report = self.php_report(self.run_export(environment={
            'MAGELENS_SNAPSHOT_TARGET_PHP': '8.5.13',
        }), blocked=True)
        self.assertEqual({v: row['status'] for v, row in report['platform']['versions'].items()},
                         {'8.3': 'failed', '8.4': 'passed', '8.5': 'failed', '8.6': 'failed'})
        self.assertEqual({row['checked'] for row in report['platform']['versions'].values()}, {5})
        self.assertEqual([(f['platform'], f['phpVersions'], f['severity']) for f in report['findings']],
                         [('php-64bit', ['8.3'], 'warning'), ('php-64bit', ['8.5'], 'blocker'),
                          ('php-64bit', ['8.6'], 'warning'), ('php-ipv6', ['8.6'], 'warning')])
        self.assertEqual(report['findings'][1]['available'], '8.5.13')

    def test_php_compatibility_extension_inventory_is_independent_of_cli(self):
        path = self.root / 'composer.json'
        path.write_text(json.dumps({**json.loads(path.read_text()), 'require': {'ext-intl': '*'}}))
        reports = []
        for target in ('', '8.4.28', '8.5.13'):
            report = self.php_report(self.run_export(environment={
                'MAGELENS_SNAPSHOT_TARGET_PHP': target, 'MAGELENS_SNAPSHOT_TARGET_EXTENSIONS': '',
            }), blocked=False)
            reports.append(report['platform'])
            shutil.rmtree(self.output)
        self.assertEqual(reports[0], reports[1])
        self.assertEqual(reports[2]['checked'], 1)
        self.assertEqual(reports[2]['unverified'], 0)

    def test_platform_check_must_be_staged_when_required_by_the_loader(self):
        self.put('vendor/composer/autoload_real.php', "<?php\nrequire __DIR__ . '/platform_check.php';\n")
        self.blocked(self.run_export(), 'Composer loader requires vendor/composer/platform_check.php')
        platform_check = self.put('vendor/composer/platform_check.php', '<?php')
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stderr)
        with tarfile.open(self.output / 'snapshot.tar.gz', 'r:gz') as snapshot:
            self.assertEqual(read_tar_file(snapshot, 'vendor/composer/platform_check.php'), platform_check.read_bytes())

    def test_both_generated_maps_must_register_declared_eager_files(self):
        for name in ('autoload_files.php', 'autoload_static.php'):
            path = self.root / 'vendor/composer' / name
            lines = path.read_text().splitlines(keepends=True)
            path.write_text(''.join(line for line in lines if '/private/addon/registration.php' not in line))
        digest = hashlib.sha256(b'vendor/private/addon/registration.php').hexdigest()
        self.blocked(self.run_export(), f'eager autoload file is missing from the generated Composer maps (path SHA-256 {digest})')

    def test_production_maps_allow_installed_development_packages(self):
        dev = {'name': 'private/dev-tool', 'version': '1.0.0', 'autoload': {'files': ['init.php']}}
        lock_path = self.root / 'composer.lock'
        lock = json.loads(lock_path.read_text())
        lock_path.write_text(json.dumps({**lock, 'packages-dev': [dev]}))
        installed_path = self.root / 'vendor/composer/installed.json'
        inventory = json.loads(installed_path.read_text())
        inventory['packages'].append({**dev, 'install-path': '../private/dev-tool'})
        installed_path.write_text(json.dumps(inventory))
        self.put('vendor/private/dev-tool/composer.json', json.dumps(dev))
        eager_path = 'vendor/private/dev-tool/init.php'
        eager_file = self.put(eager_path, '<?php')

        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stderr)
        with tarfile.open(self.output / 'snapshot.tar.gz', 'r:gz') as snapshot:
            self.assertIn(eager_path, snapshot.getnames())

        self.output = self.output.with_name('export-with-stale-map')
        eager_file.unlink()
        generated = self.root / 'vendor/composer/autoload_files.php'
        generated.write_text(generated.read_text().replace(
            'return array(\n',
            "return array(\n    '00000000000000000000000000000003' => $vendorDir . '/private/dev-tool/init.php',\n"))
        digest = hashlib.sha256(eager_path.encode()).hexdigest()
        self.blocked(self.run_export(), f'eager autoload file is missing from the snapshot (path SHA-256 {digest})')

    def test_scanner_error_does_not_publish(self):
        scanner = self.root.parent / 'broken-gitleaks'
        scanner.write_text(f'#!/bin/sh\necho {CANARY} >&2\nexit 2\n')
        scanner.chmod(0o700)
        self.blocked(self.run_export(scanner=str(scanner)), 'scanning did not complete cleanly')

    def test_scanner_read_warning_blocks_with_or_without_findings(self):
        scanner = self.root.parent / 'gitleaks-with-read-warning'
        # A non-root Gitleaks can report an unreadable file and still return success.
        make_unreadable = 'chmod 000 scan/1.txt\n' if os.geteuid() != 0 else (
            'case " $* " in\n'
            f'  *" --log-level=warn "*) echo "2:15PM WRN skipping file: {CANARY} path=scan/1.txt" >&2 ;;\n'
            'esac\n'
        )
        scanner.write_text(f'#!/bin/sh\n{make_unreadable}exec {shlex.quote(SCANNER)} "$@"\n')
        scanner.chmod(0o700)
        for marker in (None, 'ghp_' + 's1CvOq2HA8VlJfgwK4k8mLi56PtZ91EMSk2Y'):
            if marker:
                self.put('vendor/private/addon/Settings.php', f'<?php\n// {marker}\n')
            result = self.run_export(scanner=str(scanner))
            self.blocked(result, 'scanning did not complete cleanly')
            digest = hashlib.sha256(b'app/etc/config.php').hexdigest()
            self.assertIn(f'skipped snapshot entry 1 (path SHA-256 {digest})', result.stderr)

    def test_scanner_summary_must_match_the_findings_report(self):
        scanner = self.root.parent / 'gitleaks-with-incomplete-report'
        scanner.write_text('#!/bin/sh\n'
                           'echo "2:15PM WRN leaks found: 2" >&2\n'
                           'echo "scan/1.txt:2:1:2:10:generic-api-key" > findings\n'
                           'exit 42\n')
        scanner.chmod(0o700)
        self.blocked(self.run_export(scanner=str(scanner)), 'did not provide a complete findings report')


if __name__ == '__main__':
    unittest.main()
