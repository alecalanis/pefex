#!/usr/bin/env python3
"""Real desktop browsers, local file URLs, network disabled; no mock crypto."""

import base64
import hashlib
import os
import pathlib
import re
import tempfile
import unittest

from playwright.sync_api import expect, sync_playwright


ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / 'dist/pefex.html'
LEGACY = ROOT / 'tests/fixtures/legacy/standard.pefex.html'
PASSPHRASE = 'correct horse battery staple'
SECOND = 'another separate passphrase'
KEYFILE = {'name': 'key.bin', 'mimeType': 'application/octet-stream',
           'buffer': b'key material\x00\x01'}
SAMPLE_FILES = [
    ('hello.txt', b'hello PEFEX\n'),
    ('empty.bin', b''),
    ('unsafe.html', b'<script>throw new Error("must not execute")</script>'),
]
NETWORK_SCHEMES = ('http://', 'https://', 'ws://', 'wss://')
TIMEOUT = 20_000


class BrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        runner = sync_playwright().start()
        cls.addClassCleanup(runner.stop)
        engine = os.environ.get('PEFEX_BROWSER', 'chromium')
        options = {'headless': True}
        if engine == 'chromium':
            options['chromium_sandbox'] = True
            if os.environ.get('CHROMIUM'):
                options['executable_path'] = os.environ['CHROMIUM']
        cls.browser = getattr(runner, engine).launch(**options)
        cls.addClassCleanup(cls.browser.close)
        print(f'PEFEX browser: {engine} {cls.browser.version}', flush=True)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = pathlib.Path(temporary.name)
        self.context = self.browser.new_context(offline=True, accept_downloads=True)
        self.addCleanup(self.context.close)
        self.network = []
        self.errors = []
        self.context.on('request', lambda request: self.record_network(request.url))
        self.context.on('page', self.watch_page)
        self.page = self.context.new_page()
        self.page.set_default_timeout(TIMEOUT)
        self.open_app()

    def watch_page(self, page):
        page.on('pageerror', lambda error: self.errors.append(str(error)))
        page.on('websocket', lambda socket: self.record_network(socket.url))

    def record_network(self, url):
        if url.startswith(NETWORK_SCHEMES):
            self.network.append(url)

    def tearDown(self):
        self.assertEqual(self.network, [], 'Unexpected network activity')
        self.assertEqual(self.errors, [], 'Unexpected page errors')

    def open_app(self):
        self.page.goto(APP.as_uri())
        expect(self.page.locator('#encrypt')).to_be_visible(timeout=TIMEOUT)
        self.assertTrue(self.page.evaluate('isSecureContext && Boolean(crypto.subtle)'))

    def status(self, selector, text):
        expect(self.page.locator(selector)).to_contain_text(text, timeout=TIMEOUT)

    def tab(self, name):
        tab = self.page.locator(f'#tab-{name}')
        tab.click()
        expect(tab).to_have_attribute('aria-selected', 'true')
        expect(self.page.locator(f'#panel-{name}')).to_be_visible()

    def choose(self, radio):
        # Click the visible segment label, not its visually hidden native input.
        radio.locator('xpath=ancestor::label[1]').click()
        expect(radio).to_be_checked()

    def download(self, selector, path, filename=None):
        with self.page.expect_download(timeout=TIMEOUT) as event:
            self.page.locator(selector).click()
        download = event.value
        if filename is not None:
            self.assertEqual(download.suggested_filename, filename)
        download.save_as(path)
        return path.read_bytes()

    def generate(self, profile='standard', individual=False, key=False, expiry='',
                 padding=False, outer_algorithm=None, pbkdf2_layer=None, pbkdf2_cost=None):
        p = self.page
        p.locator('#files').set_input_files([
            {'name': name, 'mimeType': 'application/octet-stream', 'buffer': data}
            for name, data in SAMPLE_FILES
        ])
        advanced = (profile != 'standard' or individual or key or expiry or padding
                    or outer_algorithm is not None or pbkdf2_layer is not None)
        if not advanced:
            p.locator('#quick-password').fill(PASSPHRASE)
            return self.encrypt_and_download('generated.pefex.html')

        self.tab('advanced')
        self.choose(p.locator(f'input[name=profile][value="{profile}"]'))
        p.locator('#individual').set_checked(individual)
        if padding or expiry:
            p.get_by_text('Compression, padding and expiry', exact=True).click()
            p.locator('#padding').set_checked(padding)
            if expiry:
                p.locator('#expiry').fill(expiry)
        layers = p.locator('#layers fieldset')
        if outer_algorithm:
            self.choose(layers.first.locator(f'input.algorithm[value="{outer_algorithm}"]'))
        if pbkdf2_layer is not None:
            self.choose(layers.nth(pbkdf2_layer).locator('input.kdf[value="PBKDF2-SHA256"]'))
            expect(layers.nth(pbkdf2_layer).locator('.pbkdf2')).to_be_visible()
            if pbkdf2_cost is not None:
                layers.nth(pbkdf2_layer).locator('.pbkdf2 input').fill(str(pbkdf2_cost))
        layers.nth(0).locator('input[type=password]').fill(PASSPHRASE)
        if individual:
            layers.nth(1).locator('input[type=password]').fill(SECOND)
        if key:
            layers.nth(0).locator('input[type=file]').set_input_files(KEYFILE)
        return self.encrypt_and_download('generated.pefex.html', advanced=True)

    def encrypt_and_download(self, name, advanced=False):
        p = self.page
        p.locator('#advanced-encrypt' if advanced else '#encrypt').click()
        expect(p.locator('#result')).to_be_visible(timeout=TIMEOUT)
        output = self.path / name
        data = self.download('#download', output)
        self.assertEqual(hashlib.sha256(data).hexdigest(), p.locator('#sha256').input_value())
        self.assertEqual(hashlib.sha512(data).hexdigest(), p.locator('#sha512').input_value())
        return output, data

    def open_container(self, path):
        self.page.goto(path.as_uri())
        expect(self.page.locator('#unlock')).to_be_visible(timeout=TIMEOUT)

    def enter(self, password, keyfile=None):
        button = self.page.locator('#unlock')
        expect(button).to_be_enabled(timeout=TIMEOUT)
        if keyfile is not None:
            self.page.locator('#key').set_input_files(keyfile)
        self.page.locator('#pass').fill(password)
        button.click()

    def assert_rejected(self):
        expect(self.page.locator('#unlock')).to_be_enabled(timeout=TIMEOUT)
        self.status('#status', 'Authentication failed')
        expect(self.page.locator('#files')).to_have_count(0)
        expect(self.page.locator('#clean')).to_have_count(0)

    def assert_downloaded_files(self, files):
        for i, (name, data) in enumerate(files):
            result = self.download(f'#files div:nth-child({i + 1}) button',
                                   self.path / f'download-{i}', filename=name)
            self.assertEqual(result, data)

    def test_standard_wrong_password_keyfile_and_verifier(self):
        path, data = self.generate(key=True, padding=True, expiry='2000-01-01')
        p = self.page
        self.tab('verify')
        p.locator('#verify-file').set_input_files(path)
        p.locator('#verify').click()
        self.status('#verification', 'Checksums calculated')
        expect(p.locator('#verification')).to_have_attribute('data-tone', 'neutral')
        p.locator('#expected').fill(hashlib.sha256(data).hexdigest())
        p.locator('#verify').click()
        self.status('#verification', 'Checksum matches')
        expect(p.locator('#verification')).to_have_attribute('data-tone', 'success')
        expect(p.locator('#verification .outcome-mark')).to_have_text('✓')
        p.locator('#expected').fill('0' * 64)
        expect(p.locator('#verification')).to_be_hidden()
        p.locator('#verify').click()
        self.status('#verification', re.compile(r'Checksum doesn.t match'))
        expect(p.locator('#verification')).to_have_attribute('data-tone', 'error')

        self.open_container(path)
        self.status('#stage-info', 'Argon2id')
        self.enter('bad password', KEYFILE)
        self.assert_rejected()
        self.enter(PASSPHRASE, {**KEYFILE, 'buffer': b'wrong key material'})
        self.assert_rejected()
        self.enter(PASSPHRASE, KEYFILE)
        expect(p.locator('.outcome[data-tone=success]')).to_be_visible(timeout=TIMEOUT)
        self.status('#expiry', 'past its requested expiry')
        self.assert_downloaded_files(SAMPLE_FILES)
        p.get_by_text('Embedded app and encryption details', exact=True).click()
        clean = self.path / 'clean.html'
        data = self.download('#clean', clean, filename='pefex.html')
        self.assertEqual(data, APP.read_bytes())
        p.goto(clean.as_uri())
        expect(p.locator('#encrypt')).to_be_visible(timeout=TIMEOUT)

    def test_high_shared_and_individual(self):
        for individual in (False, True):
            with self.subTest(individual=individual):
                self.open_app()
                path, _ = self.generate('high', individual=individual,
                                        pbkdf2_layer=1 if individual else None)
                self.open_container(path)
                self.status('#stage-info', 'AES-256-GCM')
                self.status('#stage-info', 'Argon2id')
                self.enter(PASSPHRASE)
                if individual:
                    self.status('#stage-title', '2 of 2')
                    self.status('#stage-info', 'XChaCha20-Poly1305')
                    self.status('#stage-info', 'PBKDF2-SHA256')
                    self.enter(PASSPHRASE)
                    self.assert_rejected()
                    self.enter(SECOND)
                self.assert_downloaded_files(SAMPLE_FILES[:1])

    def test_tampered_ciphertext(self):
        path, data = self.generate()
        tag = b'<script type="application/octet-stream" id="pefex-payload">'
        start = data.index(tag) + len(tag)
        end = data.index(b'</script>', start)
        payload = bytearray(base64.b64decode(data[start:end], validate=True))
        payload[-1] ^= 1
        path.write_bytes(data[:start] + base64.b64encode(payload) + data[end:])
        self.open_container(path)
        self.enter(PASSPHRASE)
        self.assert_rejected()

    def test_trusted_recovery_migration_and_legacy(self):
        p = self.page
        original = LEGACY.read_bytes()
        self.tab('decrypt')
        p.locator('#recover-file').set_input_files(LEGACY)
        expect(p.locator('#recover-form')).to_be_visible(timeout=TIMEOUT)
        p.locator('#recover-pass').fill('bad password')
        p.locator('#recover-unlock').click()
        self.status('#recover-status', 'Authentication failed')
        expect(p.locator('#recover-unlock')).to_be_enabled(timeout=TIMEOUT)
        expect(p.locator('#recover-results button')).to_have_count(0)
        p.locator('#recover-pass').fill(PASSPHRASE)
        p.locator('#recover-unlock').click()
        expect(p.locator('#panel-decrypt .outcome[data-tone=success]')).to_be_visible(timeout=TIMEOUT)
        result = self.download('#recover-results button', self.path / 'recovered.txt', 'x.txt')
        self.assertEqual(result, b'test')
        expect(p.locator('#clean')).to_have_count(0)
        p.locator('#recover-migrate').click()
        expect(p.locator('#tab-encrypt')).to_have_attribute('aria-selected', 'true')
        p.locator('#quick-password').fill(SECOND)
        migrated, _ = self.encrypt_and_download('migrated.pefex.html')
        self.assertEqual(LEGACY.read_bytes(), original)
        self.open_container(migrated)
        self.enter(PASSPHRASE)
        self.assert_rejected()
        self.enter(SECOND)
        self.assert_downloaded_files([('x.txt', b'test')])

    def test_detached_signature(self):
        p = self.page
        self.tab('signatures')
        p.locator('#sign-file').set_input_files(LEGACY)
        p.locator('#signing-options summary').click()
        p.locator('#sign-key').click()
        self.status('#sign-fingerprint', 'Session key fingerprint:')
        fingerprint = p.locator('#sign-fingerprint').inner_text().split(': ', 1)[1]
        signature = self.path / 'signature.json'
        self.download('#sign', signature, filename='pefex-signature.json')
        p.locator('#signature-file').set_input_files(signature)
        p.locator('#verify-signature').click()
        self.status('#signature-status', 'UNTRUSTED identity')
        p.locator('#trusted-fingerprint').fill(fingerprint)
        p.locator('#verify-signature').click()
        self.status('#signature-status h3', re.compile('^VALID —'))
        expect(p.locator('#signature-status')).to_have_attribute('data-tone', 'success')
        p.locator('#sign-file').set_input_files({
            'name': 'changed.txt', 'mimeType': 'text/plain', 'buffer': b'changed',
        })
        p.locator('#verify-signature').click()
        self.status('#signature-status h3', re.compile('^INVALID'))
        expect(p.locator('#signature-status')).to_have_attribute('data-tone', 'error')

    def test_outer_xchacha(self):
        path, _ = self.generate(outer_algorithm='XChaCha20-Poly1305')
        self.open_container(path)
        self.status('#stage-info', 'XChaCha20-Poly1305')
        self.enter(PASSPHRASE)
        self.assert_downloaded_files(SAMPLE_FILES[:1])

    def test_pbkdf2_writer_and_legacy_direct(self):
        path, _ = self.generate(pbkdf2_layer=0, pbkdf2_cost=600001)
        self.open_container(path)
        self.status('#stage-info', 'PBKDF2-SHA256')
        self.status('#stage-info', re.compile(r'600\D?001'))
        self.enter(PASSPHRASE)
        self.assert_downloaded_files(SAMPLE_FILES[:1])

        self.open_container(LEGACY)
        self.status('#stage-info', 'PBKDF2-SHA256')
        self.enter(PASSPHRASE)
        self.assert_downloaded_files([('x.txt', b'test')])

    def test_csp_blocks_unapproved_inline_code_and_network(self):
        def probe():
            # The harness loads the DOM; these page operations must still obey its CSP.
            outcome = self.page.evaluate("""() => new Promise(resolve => {
                const violations = {};
                const done = () => resolve({
                    inlineRan: document.body.hasAttribute('data-pefex-probe-ran'),
                    violations,
                });
                document.addEventListener('securitypolicyviolation', event => {
                    violations[event.effectiveDirective] = event.blockedURI;
                    if (Object.keys(violations).length === 2) done();
                });
                const script = document.createElement('script');
                script.textContent =
                    "document.body.setAttribute('data-pefex-probe-ran', 'yes')";
                document.body.append(script);
                fetch('https://pefex-test.invalid/probe').catch(() => {});
                setTimeout(done, 2_000);
            })""")
            self.assertFalse(outcome['inlineRan'])
            blocked = outcome['violations']
            self.assertEqual(blocked.get('script-src-elem', blocked.get('script-src')), 'inline')
            self.assertTrue(blocked.get('connect-src', '').startswith('https://pefex-test.invalid'))

        probe()
        path, _ = self.generate()
        self.open_container(path)
        probe()

    def test_disclaimer_and_licenses_available_offline(self):
        p = self.page
        disclaimer = p.locator('#app-disclaimer')
        license_panel = p.locator('#app-license')
        notices = [
            'LICENSE',
            'vendor/noble-ciphers/LICENSE',
            'vendor/hash-wasm/LICENSE',
            'vendor/hash-wasm/GO-CRYPTO-LICENSE',
            'vendor/hash-wasm/GO-CRYPTO-PATENTS',
            'vendor/hash-wasm/BLAKE2B-NOTICE',
        ]

        def verify_legal_links():
            page_url = p.url
            expect(disclaimer).to_be_hidden()
            expect(license_panel).to_be_hidden()
            expect(p.locator('#root .legal-panel')).to_have_count(0)

            disclaimer_link = p.locator('#app-disclaimer-link')
            expect(disclaimer_link).to_have_attribute('href', '#app-disclaimer')
            disclaimer_link.click()
            expect(p).to_have_url(page_url + '#app-disclaimer')
            expect(disclaimer).to_be_visible()
            expect(license_panel).to_be_hidden()
            expect(disclaimer).to_contain_text('PEFEX is provided “as is” and “as available,”')
            expect(disclaimer).to_contain_text('has not been independently audited')
            disclaimer.get_by_role('link', name='Close disclaimer').click()
            expect(disclaimer).to_be_hidden()

            license_link = p.locator('#app-license-link')
            expect(license_link).to_have_attribute('href', '#app-license')
            license_link.click()
            expect(p).to_have_url(page_url + '#app-license')
            expect(disclaimer).to_be_hidden()
            expect(license_panel).to_be_visible()
            license_text = license_panel.locator('pre')
            expect(license_text).to_be_visible()
            rendered = license_text.text_content()
            for notice in notices:
                self.assertIn((ROOT / notice).read_text(encoding='utf-8').strip(), rendered)
            license_panel.get_by_role('link', name='Close license').click()
            expect(license_panel).to_be_hidden()

        verify_legal_links()
        path, _ = self.generate()
        self.open_container(path)
        verify_legal_links()
        p.locator('#app-license-link').click()
        self.enter(PASSPHRASE)
        expect(p.locator('.outcome[data-tone=success]')).to_be_visible(timeout=TIMEOUT)
        expect(license_panel).to_be_visible()

    def test_tab_keyboard_navigation_and_exclusive_choices(self):
        p = self.page
        quick = p.locator('#panel-encrypt')
        encrypt = p.locator('#tab-encrypt')
        decrypt = p.locator('#tab-decrypt')
        expect(encrypt).to_have_attribute('aria-selected', 'true')
        for field in ('#files', '#quick-password', '#encrypt'):
            expect(quick.locator(field)).to_be_visible()
        expect(p.locator('#panel-advanced')).to_be_hidden()
        expect(p.locator('#panel-verify')).to_be_hidden()
        p.locator('#quick-password').fill(PASSPHRASE)

        encrypt.focus()
        encrypt.press('ArrowRight')
        expect(decrypt).to_be_focused()
        expect(decrypt).to_have_attribute('aria-selected', 'true')
        expect(p.locator('#panel-decrypt')).to_be_visible()
        expect(quick).to_be_hidden()
        decrypt.press('Home')
        expect(encrypt).to_be_focused()
        expect(quick.locator('#quick-password')).to_have_value(PASSPHRASE)

        self.tab('advanced')
        advanced = p.locator('#panel-advanced')
        expect(advanced.locator('select')).to_have_count(0)
        default = advanced.locator('input[name=profile][value=standard]')
        high = advanced.locator('input[name=profile][value=high]')
        expect(default).to_be_checked()
        default.focus()
        default.press('ArrowRight')
        expect(high).to_be_checked()
        expect(default).not_to_be_checked()
        expect(advanced.locator('#layers fieldset')).to_have_count(2)

    def test_quick_encrypt_keeps_defaults_after_advanced_changes(self):
        p = self.page
        p.set_viewport_size({'width': 390, 'height': 820})
        self.tab('advanced')
        self.choose(p.locator('input[name=profile][value=high]'))
        self.choose(p.locator('#layers fieldset').first.locator('input.kdf[value="PBKDF2-SHA256"]'))
        self.assertTrue(p.evaluate('document.documentElement.scrollWidth <= innerWidth'))

        self.tab('encrypt')
        path, _ = self.generate()
        self.assertTrue(p.evaluate('document.documentElement.scrollWidth <= innerWidth'))
        self.open_container(path)
        self.status('#stage-title', 'Unlock files')
        self.status('#stage-info', 'AES-256-GCM')
        self.status('#stage-info', 'Argon2id')
        self.enter(PASSPHRASE)
        self.assert_downloaded_files(SAMPLE_FILES[:1])


if __name__ == '__main__':
    unittest.main(verbosity=2)
