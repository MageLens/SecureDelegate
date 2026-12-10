# Copyright (c)  MageLens

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


COLLECTOR = Path(__file__).with_name('store-snapshot.php').resolve()
PHP = os.environ.get('MAGELENS_SNAPSHOT_PHP') or shutil.which('php')
SCANNER = os.environ.get('MAGELENS_SNAPSHOT_GITLEAKS') or shutil.which('gitleaks')
CANARY = 'DEMO_SNAPSHOT_EXCLUSION_80791'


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


@unittest.skipUnless(PHP and SCANNER, 'Requires PHP CLI with curl and zip, and Gitleaks')
class SnapshotTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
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

    def run_export(self, urls=None, scanner=None, store='default'):
        return subprocess.run([PHP, str(COLLECTOR), store, str(self.output),
                               *(urls or self.urls()), scanner or SCANNER], cwd=self.root,
                              text=True, capture_output=True, timeout=60)

    def urls(self):
        return [f'http://127.0.0.1:{self.server.server_port}{path}' for path in self.server.pages]

    def blocked(self, result, message):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(message, result.stderr)
        self.assertNotIn(CANARY, result.stdout + result.stderr)
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.root.parent.glob('.magelens-snapshot-*')), [])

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
        archive = self.output / 'snapshot.zip'
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        self.assertEqual(manifest['zipSha256'], digest)
        self.assertEqual(manifest['storeCode'], 'default')
        self.assertEqual(manifest['storefrontReachability'], {'homepage': 200, 'pdp': 200, 'plp': 200})
        self.assertNotIn('storefrontChecks', manifest)
        self.assertEqual((self.output / 'snapshot.zip.sha256').read_text(), f'{digest}  snapshot.zip\n')
        self.assertNotIn(CANARY, json.dumps(manifest))
        self.assertNotIn('127.0.0.1', json.dumps(manifest))
        with zipfile.ZipFile(archive) as snapshot:
            self.assertEqual(snapshot.namelist(), [file['path'] for file in manifest['files']])
            self.assertEqual(json.loads(snapshot.read('magelens-snapshot.json')),
                             {name: manifest[name] for name in ('version', 'storeCode', 'phpVersion', 'storefrontReachability')})
            self.assertNotIn(CANARY.encode(), b''.join(snapshot.read(path) for path in snapshot.namelist()))
            self.assertEqual(snapshot.read('vendor/private/addon/registration.php'),
                             (self.root / 'vendor/private/addon/registration.php').read_bytes())
            self.assertIn('vendor/private/addon/Session/Manager.php', snapshot.namelist())
            self.assertEqual((snapshot.getinfo('bin/magento').external_attr >> 16) & 0o777, 0o755)
            self.assertIn(b"'guest_checkout' => 0", snapshot.read('app/etc/config.php'))
            self.assertIn(b"'Merchant_Addon' => 1", snapshot.read('app/etc/config.php'))
            config = self.output / 'config.php'
            config.write_bytes(snapshot.read('app/etc/config.php'))
            groups = subprocess.check_output([PHP, '-r', "echo json_encode((require $argv[1])['scopes']['groups']);",
                                              str(config)], cwd=self.root, text=True)
            self.assertEqual(json.loads(groups), [{'group_id': 0, 'code': None, 'name': '0'},
                                                  {'group_id': 1, 'code': 'main_website_store', 'name': 'main_website_store'}])
            for file in manifest['files']:
                self.assertEqual(hashlib.sha256(snapshot.read(file['path'])).hexdigest(), file['sha256'])
        again = self.run_export()
        self.assertIn('already exists', again.stderr)
        self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), digest)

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
        with zipfile.ZipFile(self.output / 'snapshot.zip') as snapshot:
            receipt = json.loads(snapshot.read('magelens-snapshot.json'))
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
                self.blocked(self.run_export(), f'Composer {target.name} metadata')
            if old is None:
                target.unlink()
            else:
                target.write_text(old)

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
        self.blocked(result, 'filename at manifest entry')
        self.assertNotIn(marker, result.stderr)

    def test_blocks_low_entropy_credential_assignments(self):
        self.put('app/code/Merchant/Addon/Settings.php', "<?php return ['api_secret' => 'demo123'];")
        result = self.run_export()
        self.blocked(result, 'Possible credential')
        self.assertNotIn('demo123', result.stderr)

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

    def test_platform_check_must_be_staged_when_required_by_the_loader(self):
        self.put('vendor/composer/autoload_real.php', "<?php\nrequire __DIR__ . '/platform_check.php';\n")
        self.blocked(self.run_export(), 'Composer loader requires vendor/composer/platform_check.php')
        platform_check = self.put('vendor/composer/platform_check.php', '<?php')
        result = self.run_export()
        self.assertEqual(result.returncode, 0, result.stderr)
        with zipfile.ZipFile(self.output / 'snapshot.zip') as snapshot:
            self.assertEqual(snapshot.read('vendor/composer/platform_check.php'), platform_check.read_bytes())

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
        with zipfile.ZipFile(self.output / 'snapshot.zip') as snapshot:
            self.assertIn(eager_path, snapshot.namelist())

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


if __name__ == '__main__':
    unittest.main()
