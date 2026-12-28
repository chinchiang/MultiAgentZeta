"""Toolkit supply-chain evidence and release policy (TK-SUP-002, TK-SUP-003, TK-SUP-004)."""
import datetime as dt
import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from toolkit.tools import supply_chain as sc


class Evidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name)

    def test_inventory_preserves_direct_transitive_and_actual_hash(self):
        artifact = self.out / 'binary'
        artifact.write_bytes(b'test')
        found = sc.acceptance.repository_components()[0]
        bom = sc.inventory(found, [{'name': 'maz-secrets', 'version': '1'}], artifact)
        items = {c['name']: c for c in bom['components']}
        self.assertEqual(items['maz-secrets']['version'], '1')
        self.assertEqual(items['maz-secrets']['hashes'][0]['content'], sc.sha(artifact))
        for name, role in [('jsonschema', 'direct'), ('attrs', 'transitive')]:
            self.assertIn({'name': 'maz:dependency', 'value': role}, items[name]['properties'])
        with self.assertRaises(ValueError):
            sc.inventory([c for c in found if c['component'] != 'jsonschema'], [], artifact)

    @patch.object(sc, 'source', return_value={'commit': 'a', 'dirty': False})
    @patch.object(sc, 'run', return_value=b'rustc test')
    def test_subject_and_source_mismatch(self, run, source):
        for name in ('maz-secrets', 'bom.cdx.json', 'audit.json'):
            (self.out / name).write_bytes(b'original')
        sc.write(self.out / 'provenance.json', sc.statement(self.out, source()))
        sc.verify(self.out)
        source.return_value['dirty'] = True
        with self.assertRaises(ValueError):
            sc.verify(self.out)
        source.return_value['dirty'] = False
        for name in ('maz-secrets', 'bom.cdx.json', 'audit.json'):
            (self.out / name).write_bytes(b'changed')
            with self.assertRaises(ValueError):
                sc.verify(self.out)
            (self.out / name).write_bytes(b'original')

    def test_corrupt_download_never_installed(self):
        dest = self.out / 'trivy'
        with patch.object(sc.urllib.request, 'urlopen', return_value=io.BytesIO(b'corrupt')):
            with self.assertRaises(ValueError):
                sc.download('https://example.invalid', dest, '0' * 64)
        self.assertFalse(dest.exists())

    def test_database_time_bounds(self):
        folder = self.out / 'db/db'
        folder.mkdir(parents=True)
        clock = sc.now()
        sc.write(folder / 'metadata.json', {'Version': 2, 'UpdatedAt': clock.isoformat(),
                 'NextUpdate': (clock + dt.timedelta(days=1)).isoformat()})
        self.assertEqual(sc.db_info(self.out, clock)['Version'], 2)
        for delta in (-1, 1):
            with self.assertRaises(ValueError):
                sc.db_info(self.out, clock + dt.timedelta(days=delta))

    def test_pypi_requires_wheel_and_advisory_data(self):
        c = dict(component='demo', version='1', digest='sha256:' + 'a' * 64)
        doc = dict(info=dict(version='1', yanked=False), vulnerabilities=[dict(id='A'), dict(id='B', withdrawn=True)],
                   urls=[dict(digests=dict(sha256='a' * 64), yanked=False, packagetype='bdist_wheel')])

        def query():
            with patch.object(sc.urllib.request, 'urlopen', return_value=io.BytesIO(json.dumps(doc).encode())):
                return sc.pypi(c)

        self.assertEqual([v['id'] for v in query()['findings']], ['A'])
        doc['urls'][0]['yanked'] = True
        with self.assertRaises(ValueError):
            query()
        doc['urls'][0]['yanked'] = False
        doc['vulnerabilities'] = None
        with self.assertRaises(ValueError):
            query()

    def test_binary_evidence_is_bound_to_content_and_never_waives_missing_inventory(self):
        for name, info in sc.transport.read_json(sc.ROOT / 'toolkit/image-evidence.json').items():
            c = {'component': name, 'digest': info['index_digest']}
            item = {'bom-ref': name}
            record = dict(target=name, image_id=info['image_id'], diff_ids=info['diff_ids'], gaps=['no inventory'], findings=[])
            sc.supplement(c, item, record)
            self.assertTrue(item['components'])
            self.assertEqual(sc.decide([record], {}), 'blocked')
            for field in ('image_id', 'diff_ids'):
                with self.assertRaises(ValueError):
                    sc.supplement(c, item, record | {field: None})
            with self.assertRaises(ValueError):
                sc.supplement(c | {'digest': 'wrong'}, item, record)

    def test_coverage_and_digest(self):
        doc = dict(SchemaVersion=2, ArtifactType='container_image', Metadata=dict(RepoDigests=['ref']))
        with self.assertRaises(ValueError):
            sc.parse_scan(doc, 'different')
        self.assertTrue(sc.parse_scan(doc, 'ref')[0]['gaps'])
        doc['Results'] = [dict(Packages=[dict(Name='demo', Version='1')], Vulnerabilities=[
            dict(Severity='HIGH', VulnerabilityID='ADV', PkgName='demo', InstalledVersion='1')])]
        self.assertFalse(sc.parse_scan(doc, 'Cargo.lock', {('demo', '1')})[0]['gaps'])
        self.assertTrue(sc.parse_scan(doc, 'Cargo.lock', {('demo', '2')})[0]['gaps'])
        doc['Metadata']['OS'] = dict(EOSL=True)
        doc['Results'][0]['Packages'].append(dict(Name='unknown'))
        report, _ = sc.parse_scan(doc, 'ref')
        self.assertEqual(len(report['gaps']), 2)
        self.assertEqual(report['findings'][0]['id'], 'ADV')


class CompilerEvidence(unittest.TestCase):
    def setUp(self):
        self.files = {name: b'x' for name in sc.rebuild.EVIDENCE}
        self.files.update({'numeric.symbols': b'GHCziInternalziNumeric_readFloat_info',
                           'headers.list': b'/usr/include/linux/kernel.h',
                           'zlib.symbols': b'T deflate'})
        self.files['numeric.map'] = b'''discarded .text.ghczminternal_GHCziInternalziNumeric_readFloat_info 0x0 0xc8 a.a(Numeric.o)
discarded .data.ghczminternal_GHCziInternalziNumeric_readFloat_closure 0x0 0x10 a.a(Numeric.o)
linked .text.ghczminternal_GHCziInternalziNumeric_readHex_info 0x10 0x5e a.a(Numeric.o)
linked .data.ghczminternal_GHCziInternalziNumeric_readHex_closure 0x20 0x10 a.a(Numeric.o)
'''
        self.lock = dict(compiler=sc.rebuild.COMPILER, files=self.digests(),
                         rest=hashlib.sha256(b'rest').hexdigest())

    def digests(self):
        return {name: hashlib.sha256(data).hexdigest() for name, data in self.files.items()}

    def test_evidence_binds_compiler_output_and_every_file(self):
        validate = sc.rebuild.validate_evidence
        validate(self.files, b'rest', self.lock)
        with self.assertRaisesRegex(ValueError, 'PostgREST binary checksum'):
            validate(self.files, b'changed', self.lock)
        with self.assertRaises(ValueError):
            validate(self.files, b'rest', dict(self.lock, compiler='other'))
        for name in sc.rebuild.EVIDENCE:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'compiler evidence checksum'):
                validate({**self.files, name: b'changed'}, b'rest', self.lock)
            with self.assertRaises(ValueError):
                validate({k: v for k, v in self.files.items() if k != name}, b'rest', self.lock)

    def test_absence_requires_positive_controls_and_expected_content(self):
        for name, value in [('zlib.symbols', b'T deflate\nT zipOpenNewFileInZip4_64'),
                            ('zlib.symbols', b'unrelated'), ('numeric.symbols', b'unrelated'),
                            ('headers.list', b'/usr/bin/tool')]:
            with self.subTest(name=name, value=value):
                original = self.files[name]
                self.files[name] = value
                with self.assertRaises(ValueError):
                    sc.rebuild.validate_evidence(self.files, b'rest', dict(self.lock, files=self.digests()))
                self.files[name] = original

    def test_link_map_needs_unique_discarded_and_live_sections_from_one_object(self):
        data = self.files['numeric.map']
        sc.rebuild.validate_numeric_map(data)
        for broken in (b'', data + data, data.split(b'linked')[0], data.replace(b'linked', b'discarded'),
                       data.replace(b'0x0 ', b'0x1 '), data.replace(b'0x10 ', b'0x0 '),
                       data.replace(b'a.a', b'b.a', 1), data.replace(b'0xc8', b'0x00'), data + b'unknown'):
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                sc.rebuild.validate_numeric_map(broken)

    def test_compiler_pins_patched_seccomp_and_lzma_without_xz_tools(self):
        lock = sc.transport.read_json(sc.rebuild.LOCK / 'builder.json')
        stage = dict(lock['packages']['builder.status'])
        self.assertEqual(stage['libseccomp2'], '2.6.2-2')
        self.assertEqual(stage['liblzma5'], '5.8.5-0maz1')
        self.assertNotIn('xz-utils', stage)
        self.assertIn('libseccomp2_2.6.2-2_amd64.deb', sc.rebuild.REST['seccomp.deb'][0])
        self.assertIn('xz-5.8.5.tar.xz', sc.rebuild.REST['xz.tar.xz'][0])

    def test_unidentified_duplicate_and_missing_static_archives_are_rejected(self):
        packages = {tuple(p): None for p in sc.transport.read_json(
            sc.rebuild.LOCK / 'builder.json')['packages']['builder.status']}
        names = ('pgcommon', 'pgport', 'pq', 'Cffi', 'c', 'm-2.36', 'gcc', 'gcc_eh', 'stdc++', 'z',
                 'crypto', 'ssl', 'gmp')
        paths = [f'/lib/lib{n}.a' for n in names]
        hashes = [(sc.LIBFFI_SHA256 if p.endswith('/libCffi.a') else '0' * 64) + '  ' + p for p in paths]

        def inventory(files, lines):
            return sc.native_inventory({'linked.txt': '\n'.join(files).encode(),
                                        'native.sha256': '\n'.join(lines).encode()}, packages)

        self.assertEqual(inventory(paths, hashes)['libpq.a']['version'], '15.20')
        self.assertEqual(inventory(paths, hashes)['libCffi.a']['version'], '3.8.3')
        self.assertIn('libffi-3.8.3.tar.gz', sc.rebuild.REST['ffi.tgz'][0])
        with self.assertRaisesRegex(ValueError, 'libffi'):
            inventory(paths, [line.replace(sc.LIBFFI_SHA256, '0' * 64) for line in hashes])
        for files, lines in [(paths + ['/lib/other.a'], hashes), (paths, hashes + hashes[:1]),
                             (paths, hashes[1:]), (paths[1:], hashes[1:])]:
            with self.assertRaises(ValueError):
                inventory(files, lines)

    def test_native_matches_require_exact_versions_and_do_not_duplicate_shared_origins(self):
        archives = {name: dict(package='libc6-dev', version='1') for name in ('libm.a', 'libc.a')}
        archives['libCffi.a'] = dict(package='libffi', version='3.8.3')
        hit = dict(package='libc6-dev', version='1', severity='HIGH', id='ADV')
        findings = [hit, dict(hit, version='2'), dict(hit, package='libc6'),
                    dict(hit, package='libffi', version='3.8.3')]
        matches = sc.native_advisories(archives, findings)
        self.assertEqual(matches, [dict(hit, archives=['libc.a', 'libm.a'])])
        self.assertNotIn('archives', hit)
        self.assertEqual(sc.decide([dict(target='compiler', findings=findings)], {}), 'blocked')

    def test_os_inventory_is_required_and_critical_still_blocks(self):
        result = dict(Class='os-pkgs', Type='debian', Packages=[dict(Name='demo', Version='1')],
                      Vulnerabilities=[dict(Severity='CRITICAL', VulnerabilityID='ADV',
                                            PkgName='demo', InstalledVersion='1')])
        doc = dict(SchemaVersion=2, ArtifactType='filesystem', Metadata=dict(OS=dict(Family='debian')),
                   Results=[result])
        record, packages = sc.parse_scan(doc, 'compiler', builder=True)
        self.assertIn(('demo', '1'), packages)
        self.assertEqual(sc.decide([dict(record, target='compiler')], {}), 'blocked')
        for change in (dict(Results=[]), dict(ArtifactType='container_image'),
                       dict(Metadata=dict(OS=dict(Family='alpine')))):
            with self.assertRaises(ValueError):
                sc.parse_scan(dict(doc, **change), 'compiler', builder=True)


class Policy(unittest.TestCase):
    today = dt.date(2026, 1, 1)
    entry = dict(target='image@digest', id='ADV', package='lib', version='1', owner='alice', approver='bob',
                 reason='isolated', issue='123', approved=today, expires=today + dt.timedelta(days=30))

    def test_no_self_approval_duplicate_wildcard_future_or_expired(self):
        for change in [dict(approver=' Alice '), dict(id='*'), dict(approved=self.today + dt.timedelta(days=1)),
                       dict(expires=self.today), dict(expires=self.today + dt.timedelta(days=31)), dict(reason='')]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                sc.exceptions({'exceptions': [self.entry | change]}, self.today)
        with self.assertRaises(ValueError):
            sc.exceptions({'exceptions': [self.entry] * 2}, self.today)

    def test_only_exact_high_may_be_waived(self):
        approvals = sc.exceptions({'exceptions': [self.entry]}, self.today)
        finding = dict(id='ADV', package='lib', version='1', severity='HIGH')
        record = dict(target='image@digest', findings=[finding])
        self.assertEqual(sc.decide([record], {}), 'blocked')
        self.assertEqual(sc.decide([record], approvals), 'passed')
        self.assertEqual(finding['exception'], '123')
        for change in [dict(target='other'), dict(gaps=['missing'])]:
            self.assertEqual(sc.decide([record | change], approvals), 'blocked')
        for change in [dict(version='2'), dict(severity='CRITICAL'), dict(severity='UNKNOWN')]:
            self.assertEqual(sc.decide([record | dict(findings=[finding | change])], approvals), 'blocked')

    def test_blocking_summary_counts_only_unresolved_findings_and_escapes_target(self):
        record = dict(target='repo\n::warning%0A@digest', gaps=['private'], findings=[
            dict(severity='HIGH'), dict(severity='HIGH', exception='private'), dict(severity='LOW')])
        self.assertEqual(sc.blocking_summary(dict(checks=[record], gaps=['private'])),
                         ['repo_::warning_0A CRITICAL=0 HIGH=1 UNKNOWN=0 gaps=1',
                          'Global policy, database or schema gaps=1'])

    def test_only_trusted_push_can_attest(self):
        workflows = sc.ROOT / '.github/workflows'
        for path in workflows.glob('*.yml'):
            text = path.read_text()
            self.assertEqual(text.count('actions/checkout@'), text.count('persist-credentials: false'))
        audit, signer = (workflows / 'supply-chain.yml').read_text().split('  provenance:')
        signer, verifier = signer.split('  verify-attestation:')
        self.assertNotIn(': write', verifier)
        self.assertNotIn('actions/checkout', verifier)
        self.assertIn('gh attestation verify maz-secrets', verifier)
        self.assertIn('--source-ref refs/heads/main --source-digest "$GITHUB_SHA"', verifier)
        self.assertIn('--signer-workflow', verifier)
        self.assertNotIn(': write', audit)
        self.assertNotIn('pull_request_target', audit)
        self.assertIn('needs: [build-maz-secrets, audit]', signer)  # signed only once the audit passed (#211)
        self.assertIn("github.event_name == 'push' && github.ref == 'refs/heads/main'", signer)
        self.assertNotIn('actions/checkout', signer)
        self.assertNotIn('run:', signer)
        self.assertIn('subject-digest: ${{ needs.build-maz-secrets.outputs.digest }}', signer)

    def test_runtime_scan_requires_actual_config_and_layer(self):
        pin = sc.e1.load_matrix()['services']['db']['compatibility']
        metadata = {'ImageID': pin['runtime_id'], 'DiffIDs': [pin['update']]}
        doc = dict(SchemaVersion=2, ArtifactType='container_image', Metadata=metadata,
                   Results=[{'Packages': [{'Name': 'busybox', 'Version': '1.37.0-r34'}]}])
        self.assertFalse(sc.parse_scan(doc, 'db', runtime=pin)[0]['gaps'])
        for change in ({'ImageID': pin['base_id']}, {'DiffIDs': []}):
            with self.assertRaises(ValueError):
                sc.parse_scan(dict(doc, Metadata={**metadata, **change}), 'db', runtime=pin)

    def test_static_dependencies_are_advisory_inputs_not_a_coverage_waiver(self):
        evidence = sc.transport.read_json(sc.ROOT / 'toolkit/image-evidence.json')['rest']
        found = {v['id']: v['severity'] for v in sc.hackage_findings(evidence)}
        self.assertEqual(found, {'HSEC-2023-0007': 'HIGH', 'HSEC-2026-0011': 'HIGH',
                                 'HSEC-2026-0013': 'CRITICAL', 'HSEC-2026-0015': 'MEDIUM'})
        evidence['haskell_units'].update(warp='3.4.17', scientific='0.3.10.0', http2='5.4.14')
        self.assertEqual([f['package'] for f in sc.hackage_findings(evidence)], ['base'])

    def test_derived_rest_keeps_base_findings_separate_and_blocks_incomplete_coverage(self):
        pin = sc.e1.load_matrix()['services']['rest']
        evidence = sc.transport.read_json(sc.ROOT / 'toolkit/image-evidence.json')['rest']
        base = dict(image_id=evidence['image_id'], diff_ids=evidence['diff_ids'], findings=[])
        record = dict(image_id=pin['compatibility']['runtime_id'], upstream=base, gaps=[], findings=[])
        item = {'bom-ref': 'rest'}
        c = dict(component='rest', digest=pin['digest'])
        sc.supplement(c, item, record)
        self.assertEqual([f['package'] for f in record['findings']], ['base'])
        self.assertIn('warp', [f['package'] for f in base['findings']])
        self.assertEqual(len([p for p in item['components'] if p['name'] == 'text']), 2)
        self.assertTrue(record['gaps'])
        with self.assertRaises(ValueError):
            sc.supplement(c, item, dict(record, image_id=base['image_id']))

    def test_go_snapshot_is_recounted_and_matches_require_review(self):
        snapshot = sc.transport.read_json(sc.ROOT / 'toolkit/auth-source.json')['advisory_snapshot']
        prefix = 'vulndb-' + snapshot['source'].rsplit('/', 1)[1] + '/data/reports/'
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory)

            def fixture(reports):
                data = io.BytesIO()
                with tarfile.open(fileobj=data, mode='w:gz') as archive:
                    for name, content in reports:
                        entry = tarfile.TarInfo(prefix + name)
                        entry.size = len(content)
                        archive.addfile(entry, io.BytesIO(content))
                digest = hashlib.sha256(data.getvalue()).hexdigest()
                (cache / digest).write_bytes(data.getvalue())
                return dict(snapshot, reports=1, sha256=digest)

            clean = ('GO-2026-0001.yaml', b'other')
            pin = fixture([clean])
            self.assertEqual(sc.verify_go_snapshot(cache, pin)['reports'], 1)
            for invalid in (dict(pin, reports=2), dict(pin, reports=True), dict(pin, matches=None),
                            dict(pin, query='other'), dict(pin, source='file:///tmp/x'),
                            fixture([clean, clean]), fixture([]),
                            fixture([('report.yaml', b'github.com/Joho/Godotenv')])):
                with self.assertRaises(ValueError):
                    sc.verify_go_snapshot(cache, invalid)
            (cache / pin['sha256']).write_bytes(b'changed')
            with self.assertRaises(ValueError):
                sc.verify_go_snapshot(cache, pin)

    def test_local_fork_requires_all_and_only_reviewed_production_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            files = {}
            for name in ('go.mod', 'godotenv.go', 'parser.go'):
                (root / name).write_bytes(name.encode())
                files[name] = sc.sha(root / name)
            (root / 'parser_test.go').touch()
            sc.rebuild.check_fork(root, files)
            with self.assertRaises(ValueError):
                sc.rebuild.check_fork(root, dict(files, **{'parser.go': '0' * 64}))
            with self.assertRaises(ValueError):
                sc.rebuild.check_fork(root, {'go.mod': files['go.mod']})
            (root / 'extra.go').touch()
            with self.assertRaises(ValueError):
                sc.rebuild.check_fork(root, files)

    def test_local_fork_source_preserves_missing_version_gap(self):
        source = sc.transport.read_json(sc.ROOT / 'toolkit/auth-source.json')
        c = {'component': 'auth', 'digest': source['index_digest']}
        record = dict(image_id=source['image_id'], gaps=['unversioned component: ' + source['module']])
        item = {'bom-ref': 'auth'}
        sc.supplement(c, item, record)
        self.assertTrue(record['gaps'])
        self.assertIn(source['tree'], item['components'][0]['version'])
        with self.assertRaises(ValueError):
            sc.supplement(c, item, dict(record, image_id='stale'))

    def test_installed_security_update_identity_requires_exact_version(self):
        packages = {('login', '1:4.13+dfsg1-4ubuntu3.4'): None, ('passwd', '1:4.13+dfsg1-4ubuntu3.4'): None}
        sc.check_installed('kong', packages)
        sc.check_installed('auth', {(p, '1.38.0-r13'): None for p in ('busybox', 'busybox-binsh', 'ssl_client')})
        with self.assertRaises(ValueError):
            sc.check_installed('db', {(p, '1.37.0-r34'): None for p in ('busybox', 'busybox-binsh', 'ssl_client')})
        with self.assertRaises(ValueError):
            sc.check_installed('kong', {('login', '1:4.13+dfsg1-4ubuntu3.2'): None})


class RebuildChecks(unittest.TestCase):
    def test_vendor_input_and_pagination(self):
        pg = '<tr><td>CVE-2026-12345</td><td>15</td><td>16.2, 15.20</td></tr>'
        issue = dict(package={'name': 'libffi'}, patched_versions='3.8.3', vulnerable_version_range='< 3.8.3')
        row = dict(ghsa_id='GHSA-1234-5678-9012', withdrawn_at=None, vulnerabilities=[issue])
        fixes = sc.source_fixes(pg, [row])
        self.assertEqual(fixes['postgresql'], {'CVE-2026-12345': '15.20'})
        for html, rows in [(pg, []), (pg, [row, row]), ('', [row]), (pg + pg, [row]),
                           (pg.replace('15.20', 'unknown'), [row]), (pg, [dict(row, withdrawn_at='today')])]:
            with self.assertRaises(ValueError):
                sc.source_fixes(html, rows)
        url = 'https://api.github.com/repositories/321154/security-advisories?per_page=100&after=abc%3D'
        link = f'<{url}>; rel="next"'
        self.assertEqual(sc.next_advisories(link), url)
        for bad in [link + link, link.replace('321154', '99'), link.replace('github.com', 'example.invalid')]:
            with self.assertRaises(ValueError):
                sc.next_advisories(bad)

    def test_static_comparisons_do_not_suppress_scanner_results(self):
        files = {'libpq.a': dict(package='postgresql', version='15.20'),
                 'libz.a': dict(package='zlib1g-dev', version='1:1.3')}
        hit = dict(package='zlib1g-dev', version='1:1.3', severity='CRITICAL', id='issue', fixed='')
        record = dict(native_archives=files, findings=[hit], target='builder',
                      linked_debian_findings=sc.native_advisories(files, [hit]))
        sc.assess_compiler(record)
        self.assertEqual(hit['assessment']['archives'], ['libz.a'])
        self.assertEqual(sc.decide([record], {}), 'blocked')
        fixes = {'postgresql': {'old': '15.20', 'new': '15.21'}}
        result = sc.assess_archives(record, {('zlib1g-dev', '1:1.3')}, fixes)
        self.assertEqual(result['libpq.a']['matches'], ['new'])
        self.assertEqual(result['libz.a']['matches'], ['issue'])
        with self.assertRaises(ValueError):
            sc.assess_archives(record, {}, fixes)
        gap = 'static native library advisory coverage incomplete'
        service = dict(properties=[{'name': 'maz:inventory-gap', 'value': gap}])
        rest = dict(rebuilt_binary={'sha256': 'digest'}, gaps=[gap, 'unscanned'])
        builder = dict(output_sha256='wrong', native_archives=files, native_comparisons=result)
        with self.assertRaises(ValueError):
            sc.attach_native([rest], service, builder)
        sc.attach_native([rest], service, dict(builder, output_sha256='digest'))
        self.assertEqual(rest['gaps'], ['unscanned'])
        self.assertEqual(service['properties'], [])

    def test_fork_version_is_bound_to_reviewed_files_and_locked_build(self):
        source = sc.transport.read_json(sc.ROOT / 'toolkit/auth-source.json')
        module = source['module']
        fork = dict(name=module, version='unknown')
        item = dict(components=[fork])
        record = dict(local_module_source=source, rebuilt_binary=sc.security_layer.binary_pin('auth'),
                      gaps=['unversioned component: ' + module])
        with self.assertRaises(ValueError):
            sc.identify_fork(item, record)
        with self.assertRaises(ValueError):
            sc.rebuild.fork_version(dict(source, files={**source['files'], 'parser.go': '0' * 64}))
        record['verified_go_snapshot'] = source['advisory_snapshot']
        sc.identify_fork(item, record)
        self.assertEqual(fork['version'], source['fork_version'])
        self.assertIn('review pending', record['gaps'][0])

    def test_direct_numeric_reference_blocks_even_before_linking(self):
        for text in (b'Numeric.readHex', b'import Numeric (readFloat)'):
            data = io.BytesIO()
            with tarfile.open(fileobj=data, mode='w') as tar:
                sc.rebuild.add(tar, 'Numeric.hs', text)
            if text.endswith(b'Hex'):
                self.assertEqual(sc.rebuild.check_numeric_sources(data.getvalue()), 1)
            else:
                with self.assertRaisesRegex(ValueError, 'readFloat'):
                    sc.rebuild.check_numeric_sources(data.getvalue())

    def test_compiler_cross_check_preserves_unassessed_rows(self):
        from toolkit.tools import compiler_review
        before = {'findings': [dict(id='CVE-1', package='zlib1g-dev', severity='CRITICAL', version='1:1.0'),
                               dict(id='unknown', package='other', severity='UNKNOWN', version='1')]}
        after = {'findings': [], 'native_archives': {'libz.a': dict(package='zlib1g-dev', version='1:1.3')}}
        tracker = {'zlib': {'CVE-1': {'releases': {'sid': dict(status='resolved', fixed_version='1:1.2')}}}}
        rows = list(compiler_review.review(before, after, tracker, {'zlib1g-dev': '1:1.3'}))
        self.assertEqual(rows[0][9:11], ['at_or_above', 'libz.a'])
        self.assertEqual(rows[1][9], 'unverified')
        self.assertEqual(compiler_review.compare('1.0~rc1', '1.0'), 'below')
        with self.assertRaises(ValueError):
            compiler_review.compare('bad', '1.0')

    def test_go_metadata_requires_exact_replacement_of_the_pinned_dependency(self):
        dep = '\tdep\tgithub.com/joho/godotenv\tv1.5.1\n'
        lines = dep + '\t=>\t./internal/forks/godotenv\t(devel)\t\n'
        sc.rebuild.check_embedded_fork(lines)
        for wrong in ('', dep, lines * 2, lines.replace('1.5.1', '1.5.2'), lines.replace('forks', 'old')):
            with self.assertRaises(ValueError):
                sc.rebuild.check_embedded_fork(wrong)

    def test_distribution_records_bind_versions_and_never_waive_critical(self):
        lock = sc.transport.read_json(sc.rebuild.LOCK / 'builder.json')
        reviews = sc.transport.read_json(sc.rebuild.LOCK / 'applicability.json')
        packages = {tuple(row) for row in lock['packages']['builder.status']}
        hits = [dict(package=r['package'], version=r['version'], id=r['id'], severity='CRITICAL')
                for r in reviews['reviews'] if r['id'] in ('CVE-2026-143060', 'CVE-2023-45853')]
        record = dict(evidence=lock['files'], findings=hits, target='compiler')
        sc.bind_reviews(record, reviews, packages)
        self.assertEqual(len(hits), 3)
        self.assertEqual({f['applicability']['distribution'] for f in hits}, {'sid', 'trixie'})
        self.assertEqual(sc.decide([record], {}), 'blocked')
        with self.assertRaises(ValueError):
            sc.bind_reviews(record, reviews, set())
        with self.assertRaises(ValueError):
            sc.bind_reviews(record, dict(reviews, evidence={}), packages)
        with self.assertRaises(ValueError):
            sc.bind_reviews(record, dict(reviews, packages={}), packages)
        with self.assertRaises(ValueError):
            sc.bind_reviews(record, dict(reviews, reviews=[]), packages)

    def test_fork_receipt_must_match_the_reviewed_version_and_binary(self):
        source = sc.transport.read_json(sc.ROOT / 'toolkit/auth-source.json')
        pin = sc.security_layer.binary_pin('auth')
        receipt = sc.rebuild.fork_receipt(source, pin['sha256'])
        for changed in [dict(receipt, tests_passed=False), dict(receipt, review={}), receipt]:
            module = source['module']
            record = dict(local_module_source=source, rebuilt_binary=pin, verified_go_snapshot=source['advisory_snapshot'],
                          gaps=['unversioned component: ' + module])
            item = dict(components=[dict(name=module, version='unknown')])
            if changed == receipt:
                sc.identify_fork(item, record, changed)
                self.assertEqual(record['gaps'], [])
            else:
                with self.assertRaises(ValueError):
                    sc.identify_fork(item, record, changed)

    def test_supply_chain_scripts_and_dependabot_hygiene(self):
        sh = (sc.ROOT / 'toolkit/tools/supply-chain.sh').read_text()
        self.assertIn('export TRIVY_CACHE_DIR="$work/maz-cache"', sh)
        self.assertIn('--cache "$work/maz-cache"', sh)
        self.assertIn('toolkit/bedrock.lock', sh)
        self.assertIn('toolkit/support-matrix.json', sh)
        self.assertIn('bin_digest', sh)
        matrix = sc.e1.load_matrix()
        self.assertEqual(matrix['python_versions']['versions'], ['3.12', '3.13', '3.14'])
        for tool in ('trivy', 'syft', 'gitleaks'):
            self.assertIn(tool, matrix['tools'])
            self.assertEqual(len(matrix['tools'][tool]['archive_sha256']), 64)
            self.assertEqual(len(matrix['tools'][tool]['binary_sha256']), 64)
        install = (sc.ROOT / 'toolkit/tools/install.sh').read_text()
        self.assertLess(install.index('rm -rf .venv'), install.index('-m venv --without-pip .venv'))
        fetch = (sc.ROOT / 'toolkit/tools/fetch-supabase-cli.sh').read_text()
        self.assertIn('umask 077', fetch)
        self.assertIn("--proto '=https'", fetch)
        self.assertIn('--max-time', fetch)
        rebuild_src = (sc.ROOT / 'toolkit/tools/rebuild_services.py').read_text()
        self.assertLess(rebuild_src.index("go('mod', 'verify')"), rebuild_src.index("go('build'"))
        self.assertLess(rebuild_src.index("go('mod', 'verify')"), rebuild_src.index("'go', 'test'"))
        dep = (sc.ROOT / '.github/dependabot.yml').read_text()
        for ecosystem in ('github-actions', 'cargo', 'pip', 'gomod'):
            self.assertIn(f'package-ecosystem: {ecosystem}', dep)

    def test_vendor_fixes_sends_github_token_when_present(self):
        import io
        import os
        from unittest.mock import patch
        baseline = sc.transport.read_json(sc.rebuild.LOCK / 'native-fixes.json')
        pg_html = ''.join(f'<tr><td>{cve}</td><td>15</td><td>{ver}</td></tr>'
                          for cve, ver in baseline['postgresql'].items())
        ffi_rows = [{'ghsa_id': ghsa, 'withdrawn_at': None,
                     'vulnerabilities': [{'package': {'name': 'libffi'},
                                          'patched_versions': ver,
                                          'vulnerable_version_range': f'< {ver}'}]}
                    for ghsa, ver in baseline['libffi'].items()]
        seen_headers = []

        class FakeResp(io.BytesIO):
            def __init__(self, body, headers=None):
                super().__init__(body)
                self.headers = headers or {}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_urlopen(req, timeout=None):
            if isinstance(req, sc.urllib.request.Request):
                seen_headers.append(dict(req.header_items()))
                return FakeResp(json.dumps(ffi_rows).encode())
            return FakeResp(pg_html.encode())

        with patch.dict(os.environ, {'GITHUB_TOKEN': 'test-token-123'}), \
                patch.object(sc.urllib.request, 'urlopen', side_effect=fake_urlopen):
            fixes = sc.vendor_fixes()
        self.assertEqual(fixes['postgresql'], baseline['postgresql'])
        self.assertEqual(fixes['libffi'], baseline['libffi'])
        self.assertEqual(len(seen_headers), 1)
        self.assertEqual(seen_headers[0].get('Authorization'), 'Bearer test-token-123')


class APrebuiltMazSecrets(unittest.TestCase):
    """TK-SUP-002 (#211): in CI the audit takes the maz-secrets the build job made instead of building one. It takes
    the file only at the digest that job reported, and then runs no cargo."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name) / 'out'
        self.out.mkdir()
        self.built = Path(self.tmp.name) / 'maz-secrets'
        self.built.write_bytes(b'\x7fELF a build from the build job')
        self.digest = 'sha256:' + hashlib.sha256(self.built.read_bytes()).hexdigest()
        self.commands = []
        real = sc.run

        def run(*cmd, **kwargs):  # the process boundary: record every command; cargo must not be among them
            self.commands.append(cmd)
            if cmd[0] == 'cargo' or 'check_rust_toolchain.py' in ' '.join(map(str, cmd)):
                return b''
            return real(*cmd, **kwargs)
        patcher = patch.object(sc, 'run', side_effect=run)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_file_is_taken_at_its_digest_and_no_cargo_runs(self):
        revision = sc.build(self.out, prebuilt=(self.built, self.digest))
        self.assertEqual((self.out / 'maz-secrets').read_bytes(), self.built.read_bytes())
        self.assertFalse([c for c in self.commands if c[0] == 'cargo'], self.commands)
        self.assertEqual(revision, sc.source())

    def test_a_file_whose_digest_differs_is_refused_and_nothing_is_written(self):
        for digest in ('sha256:' + '0' * 64, self.digest[7:], 'sha256:' + self.digest[7:].upper(), ''):
            with self.subTest(digest=digest):
                with self.assertRaisesRegex(ValueError, 'prebuilt maz-secrets'):
                    sc.build(self.out, prebuilt=(self.built, digest))
                self.assertFalse((self.out / 'maz-secrets').exists())

    def test_a_missing_file_is_refused(self):
        with self.assertRaises(OSError):
            sc.build(self.out, prebuilt=(Path(self.tmp.name) / 'absent', self.digest))
        self.assertFalse((self.out / 'maz-secrets').exists())

    def test_a_file_over_the_limit_is_refused_as_too_large(self):
        with patch.object(sc, 'PREBUILT_LIMIT', len(self.built.read_bytes()) - 1):
            with self.assertRaisesRegex(ValueError, 'larger than'):
                sc.build(self.out, prebuilt=(self.built, self.digest))
        self.assertFalse((self.out / 'maz-secrets').exists())

    def test_the_provenance_says_the_file_was_taken_at_its_digest_from_the_build_job(self):
        revision = sc.build(self.out, prebuilt=(self.built, self.digest))
        for name in ('bom.cdx.json', 'audit.json'):
            (self.out / name).write_text('{}')
        doc = sc.statement(self.out, revision, self.digest)
        self.assertEqual(doc['predicate']['buildDefinition']['externalParameters']['prebuilt'], self.digest)
        self.assertEqual(doc['predicate']['runDetails']['builder']['id'],
                         'https://github.com/chinchiang/MultiAgentZeta/.github/workflows/supply-chain.yml#build-maz-secrets')
        self.assertEqual(doc['subject'][0], {'name': 'maz-secrets', 'digest': {'sha256': self.digest[7:]}})
        built_here = sc.statement(self.out, revision)
        self.assertNotIn('prebuilt', built_here['predicate']['buildDefinition']['externalParameters'])
        self.assertTrue(built_here['predicate']['runDetails']['builder']['id'].endswith('toolkit/tools/supply_chain.py'))
        sc.write(self.out / 'provenance.json', doc)
        sc.verify(self.out)  # the prebuilt record checks against itself
        sc.write(self.out / 'provenance.json', built_here)
        sc.verify(self.out)

    def test_the_command_line_takes_both_the_file_and_its_digest_or_neither(self):
        from contextlib import redirect_stderr
        for argv in (['--prebuilt', str(self.built)], ['--prebuilt-sha256', self.digest],
                     ['--verify', '--prebuilt', str(self.built), '--prebuilt-sha256', self.digest]):
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()):
                self.assertEqual(sc.main(['--out', str(self.out / 'new'), *argv]), 2)
            self.assertFalse((self.out / 'new').exists())
