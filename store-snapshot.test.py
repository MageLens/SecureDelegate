# Copyright (c)  MageLens

import hashlib
import json
import os
import pty
import re
import shlex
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
PHAR = os.environ.get('MAGELENS_SNAPSHOT_PHAR')
if PHAR and not (PHP and SCANNER and Path(PHAR).is_file()):
    raise RuntimeError('Packaged CLI tests require PHP, Gitleaks and an existing PHAR')
EXPORTER = [PHP, str(Path(PHAR).resolve() if PHAR else COLLECTOR)]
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

    def run_export(self, urls=None, scanner=None, store='default', extra=(), key=None):
        scanners = [scanner] if scanner else ([] if PHAR else [SCANNER])
        return subprocess.run([*EXPORTER, store, str(self.output),
                               *(urls or self.urls()), *scanners, *extra], cwd=self.root,
                              input=key, text=True, capture_output=True, timeout=60)

    def urls(self):
        return [f'http://127.0.0.1:{self.server.server_port}{path}' for path in self.server.pages]

    @unittest.skipUnless(PHAR, 'Requires the packaged PHAR')
    def test_guided_export_uses_bundled_scanner_and_prints_output(self):
        for cwd, build_answers in ((self.root, ['']), (self.root.parent, ['missing', str(self.root)])):
            with self.subTest(cwd=cwd):
                terminal, stdin = pty.openpty()
                self.addCleanup(os.close, terminal)
                self.addCleanup(os.close, stdin)
                answers = [*build_answers, '', '', *self.urls()]
                os.write(terminal, ('\n'.join(answers) + '\n').encode())
                prior = set(self.root.parent.glob('securedelegate-*'))
                result = subprocess.run(EXPORTER, cwd=cwd, stdin=stdin, text=True, capture_output=True,
                                        env={**os.environ, 'HOME': str(self.root.parent)}, timeout=60)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.count('Magento build directory'), len(build_answers))
                self.assertEqual(result.stdout.count('Homepage URL'), 2)
                self.assertIn('Product detail page URL', result.stdout)
                self.assertIn('Category listing page URL', result.stdout)
                (output,) = set(self.root.parent.glob('securedelegate-*')) - prior
                self.assertIn(str(output / 'snapshot.zip'), result.stdout)
                self.assertEqual(output.stat().st_mode & 0o777, 0o700)
                self.assertEqual(set(path.name for path in output.iterdir()),
                                 {'manifest.json', 'snapshot.zip', 'snapshot.zip.sha256'})
                with zipfile.ZipFile(output / 'snapshot.zip') as archive:
                    receipt = json.loads(archive.read('magelens-snapshot.json'))
                    self.assertEqual(receipt['storeCode'], 'default')
                    self.assertEqual(receipt['storefrontReachability'], {'homepage': 200, 'pdp': 200, 'plp': 200})
                self.assertEqual(list(self.root.parent.glob('.magelens-snapshot-*')), [])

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

    def restore(self, mode, mapping, archive, output, kit=None, key='a1' * 32):
        inputs = [str(kit)] if kit is not None else []
        return subprocess.run([*EXPORTER, mode, str(mapping), str(archive), *inputs, str(output)],
                              cwd=self.root, input=key, text=True, capture_output=True, timeout=60)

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
        archive = self.output / 'snapshot.zip'
        manifest = self.output / 'manifest.json'
        self.assertNotIn('acmeline', manifest.read_text().lower())
        self.assertEqual(sorted(path.name for path in self.output.iterdir()),
                         ['manifest.json', 'snapshot.zip', 'snapshot.zip.sha256'])
        masked = self.root.parent / 'masked-shop'
        with zipfile.ZipFile(archive) as snapshot:
            self.assertTrue(set(excluded).isdisjoint(snapshot.namelist()))
            self.assertNotIn(names.name, snapshot.namelist())
            self.assertNotIn(mapping.name, snapshot.namelist())
            for path in snapshot.namelist():
                self.assertNotIn('acmeline', path.lower())
                content = snapshot.read(path)
                self.assertNotIn(b'acmeline', content.lower())
                self.assertNotIn(CANARY.encode(), content)
                self.assertNotIn(b'a1' * 32, content)
            self.assertIn(f'app/code/{alias}/Badge/Block/{alias}.php', snapshot.namelist())
            self.assertIn(f'vendor/{lower}/addon/registration.php', snapshot.namelist())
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
                archive = self.output / 'snapshot.zip'
                with zipfile.ZipFile(archive) as snapshot:
                    composer_bytes = snapshot.read('composer.json')
                    lock_bytes = snapshot.read('composer.lock')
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
        first = self.output.rename(self.root.parent / 'first-export') / 'snapshot.zip'
        result = self.mask_export(names, self.root.parent / 'second.sealed', key='b2' * 32)
        self.assertEqual(result.returncode, 0, result.stderr)
        alias = re.search(r'Rule 1 → ([A-Za-z0-9]+)', result.stdout)[1]
        second = self.output / 'snapshot.zip'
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
        archive = self.output / 'snapshot.zip'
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
        archive = self.root.parent / 'snapshot.zip'
        for number in range(32):
            with zipfile.ZipFile(archive, 'w') as bundle:
                bundle.writestr(zipfile.ZipInfo('lib/README.md'), f'Synthetic snapshot fixture {number}\n')
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            match = re.search('[a-f]{4}', digest)
            if match:
                break
        self.assertIsNotNone(match)
        alias = match[0]
        name = f'{alias[0]}xyz'
        mapping = self.root.parent / 'recovery.sealed'
        subprocess.run([PHP, '-r', "class SnapshotError extends RuntimeException {} "
                        "require $argv[1]; (new SnapshotNames([['name' => $argv[3], 'alias' => $argv[4]]]))"
                        "->seal($argv[2], hex2bin(str_repeat('a1', 32)), $argv[5]);",
                        str(COLLECTOR.with_name('store-snapshot-names.php')), str(mapping), name, alias, digest], check=True)
        kit = self.root.parent / 'kit.zip'
        with zipfile.ZipFile(kit, 'w') as bundle:
            self.write_kit_manifest(bundle, archive)
            bundle.writestr('tests/badge.spec.js', f'const selector = "#{alias}-badge";\n')
        restored = self.root.parent / 'restored'
        result = self.restore('restore-kit', mapping, archive, restored, kit=kit)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads((restored / 'delivery/manifest.json').read_text())['sourceSnapshotSha256'], digest)
        self.assertIn(f'#{name}-badge', (restored / 'tests/badge.spec.js').read_text())

    def test_restore_kit_rejects_an_inconsistent_original_inventory(self):
        names, mapping = self.masking_inputs()
        exported = self.mask_export(names, mapping)
        self.assertEqual(exported.returncode, 0, exported.stderr)
        archive = self.output / 'snapshot.zip'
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
        archive = self.output / 'snapshot.zip'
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
        with zipfile.ZipFile(self.output / 'snapshot.zip') as snapshot:
            receipt = json.loads(snapshot.read('magelens-snapshot.json'))
            self.assertEqual(receipt['storeCode'], alias.lower())
            self.assertEqual(receipt['storefrontReachability'], {'homepage': 200, 'pdp': 200, 'plp': 200})
            self.assertNotIn('storefrontChecks', receipt)
            self.assertNotIn(b'acmeline', snapshot.read('app/etc/config.php'))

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
        with zipfile.ZipFile(self.output / 'snapshot.zip') as snapshot:
            config = snapshot.read(f'app/code/{alias}/Badge/etc/module.xml')
            self.assertIn(f'{alias[:4]}{alias[4].upper()}{alias[5:]}_Badge'.encode(), config)

    def test_restore_rejects_wrong_keys_tampering_and_unreviewed_inputs(self):
        names, mapping = self.masking_inputs()
        self.put('app/code/Acmeline/Badge/etc/module.xml', '<module name="Acmeline_Badge"/>')
        result = self.mask_export(names, mapping)
        self.assertEqual(result.returncode, 0, result.stderr)
        archive = self.output / 'snapshot.zip'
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
        different = self.root.parent / 'different.zip'
        with zipfile.ZipFile(different, 'w') as bundle:
            bundle.writestr('tests/Avrzmilt.spec.js', '// Avrzmilt\n')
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
