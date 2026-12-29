"""Release gates for the independently reported P0/P1 defects."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import step_text_audit as target
from tests.test_step_text_audit import file

ROOT = Path(target.__file__).resolve().parent
EVIDENCE = ROOT / 'evidence'
RUNS = ('native-run-1', 'native-run-2')
PROFILES = ('declared', 'legacy-ascii')
PI = 'π'.encode()
FAKE = b"FILE_DESCRIPTION(('fake'),'4;1'); ENDSEC;"
NATIVE = EVIDENCE / RUNS[0] / 'native-unicode.stp'
MODERN = EVIDENCE / RUNS[0] / 'derived-modern-header.stp'

class ReleaseRegressions(unittest.TestCase):
    def test_wrapped_comment_does_not_supply_profile(self):
        for nl in (b'', b'\n', b'\r\n', b'\r'):
            with self.subTest(nl=nl):
                data = NATIVE.read_bytes().replace(b'HEADER;', b'HEADER; /'+nl+b'*'+FAKE+b'*'+nl+b'/')
                result = target.audit(data)
                self.assertEqual((result['implementation_level'],result['exit_code'],result['raw_non_ascii_bytes']),('2;1',1,46))

    def test_wrapped_comment_quotes_redacted(self):
        for nl in (b'', b'\n', b'\r\n', b'\r'):
            comment = b'/'+nl+b"* ' */"
            data = file(b"#7=PRODUCT("+comment+b"'#778=PRIVATE_MARKER"+PI+b"'"+comment+b");", b'4;1')
            result = target.audit(data)
            self.assertEqual(result['exit_code'],0)
            self.assertEqual([(x['entity_id'],x['entity_type'],x['byte_offset']) for x in result['findings']],
                             [('7','PRODUCT',data.index(PI))])
            self.assertNotIn('PRIVATE_MARKER',json.dumps(result))

    def test_anchor_uri_opaque_and_never_entity_context(self):
        for anchors in (b"<bolt's> = '#31=VALUE_ONLY"+PI+b"'; <socket's> = #7;",
                        b"<https://intranet/secret#99=CONFIDENTIAL_PART"+PI+b"> = #7;",
                        b"<http://example.com/a/*b> = #7;",
                        b"<http://example.com/a/\n*b> = #7;"):
            data = MODERN.read_bytes().replace(b'DATA;',b'ANCHOR;'+anchors+b'ENDSEC;DATA;',1)
            r = target.audit(data)
            self.assertEqual(r['exit_code'],0)
            for item in r['findings']:
                if item['byte_offset'] < data.index(b'DATA;'):
                    self.assertIsNone(item['entity_id'])
                    self.assertIsNone(item['entity_type'])
            for marker in ('VALUE_ONLY','CONFIDENTIAL_PART','intranet'):
                self.assertNotIn(marker,json.dumps(r))

    def test_bad_header_and_marker_order(self):
        src = MODERN.read_bytes()
        for data in (src.replace(b'HEADER;',b'HEADER',1),
                     src.replace(b'ENDSEC;',b'ENDSEC',1),
                     b'DATA;'+src,
                     src.replace(b'ISO-10303-21;\nHEADER;', b'ISO-10303-21;\nDATA;HEADER;',1),
                     src.replace(b'END-ISO-10303-21;',b'').replace(b'HEADER;',b'END-ISO-10303-21;HEADER;',1),
                     src.replace(b"FILE_DESCRIPTION(('FreeCAD Model'),'4;1');",b'').replace(b'ENDSEC;\nDATA;',b'DATA;'+FAKE,1),
                     src.replace(b"FILE_DESCRIPTION(('FreeCAD Model'),'4;1');",b"FILE_DESCRIPTION(('a'),'4;1') FILE_DESCRIPTION(('b'),'4;1');")):
            self.assertEqual(target.audit(data)['exit_code'],2)

    def test_wrapped_tokens_print_controls_and_envelope_spaces(self):
        data = MODERN.read_bytes()
        data = data.replace(b'ISO-10303-21;',b'ISO-10303-21 \n;')
        data = data.replace(b'FILE_DESCRIPTION(',b'FILE_DES\r\nCRIPTION\\N\\(')
        data = data.replace(b'4;1',b'4;\\F\\\r1')
        r = target.audit(data)
        self.assertEqual((r['exit_code'],r['implementation_level']),(0,'4;1'))
        expected = [(m.start(),m.end()-m.start()) for m in re.finditer(rb'[^\x00-\x7f]+',data)]
        self.assertEqual([(x['byte_offset'],x['raw_byte_count']) for x in r['findings']],expected)
        for x in r['findings']:
            before=data[:x['byte_offset']].split(b'\n')
            self.assertEqual((x['line'],x['byte_column']),(len(before),len(before[-1])+1))

    def test_context_length_and_output_bounded(self):
        for ident,entity in ((b'7',b'X'*65536),(b'7'*65536,b'PRODUCT')):
            data=file(b'#'+ident+b'='+entity+b"('"+(PI+b'_')*100+b"');")
            r=target.audit(data)
            self.assertEqual((r['exit_code'],r['raw_non_ascii_spans']),(1,100))
            self.assertLess(len(json.dumps(r)),32768)
            self.assertTrue(all(len(f['entity_id'] or '')<=128 and len(f['entity_type'] or '')<=128 for f in r['findings']))

    def test_incremental_decode_matches_original_boundary(self):
        for raw in (b'a'*65535+PI, b'a'*65535+b'\xe4\xff',b'a'*65535+b'\xe4\xb8',
                    b'a'*65534+b'\xf0\x9f\x98\x80'):
            try:
                raw.decode('utf8')
                expected=None
            except UnicodeDecodeError as exc:
                expected=exc.start
            self.assertEqual(target._utf8_error(raw),expected)

    def test_memory_error_inconclusive_and_summary_redacts_offsets(self):
        with patch.object(target,'audit',side_effect=MemoryError), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(target.main([str(NATIVE)]),2)
            self.assertEqual(json.loads(out.getvalue())['errors'],['MemoryError'])
        r=target.audit((EVIDENCE/RUNS[0]/'native-long-unicode.stp').read_bytes(),max_findings=0)
        self.assertEqual((r['exit_code'],r['errors'],r['findings']),(2,['invalid_UTF8'],[]))

    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux address-space probe')
    def test_small_input_under_address_space_cap(self):
        import resource
        def limit():
            n=240*1024**2
            resource.setrlimit(resource.RLIMIT_AS,(n,n))
        result=subprocess.run([sys.executable,'-B',str(ROOT/'step_text_audit.py'),
                               str(EVIDENCE/RUNS[0]/'native-ascii.stp')],
                              capture_output=True,timeout=20,preexec_fn=limit)
        self.assertEqual((result.returncode,result.stderr),(0,b''))
        self.assertEqual(json.loads(result.stdout)['exit_code'],0)

class ArchivedEvidence(unittest.TestCase):
    def test_manifest_exact_set_and_sha256(self):
        paths={p.relative_to(EVIDENCE).as_posix() for run in RUNS for p in (EVIDENCE/run).rglob('*') if p.is_file()}
        entries={}
        for line in (EVIDENCE/'SHA256SUMS').read_text('ascii').splitlines():
            self.assertRegex(line,r'^[0-9a-f]{64}  [^\\]+$')
            digest,name=line.split('  ',1)
            self.assertNotIn(name,entries)
            entries[name]=digest
        self.assertEqual(len(entries),38)
        self.assertEqual(set(entries),paths)
        for name,digest in entries.items():
            with self.subTest(name=name):
                self.assertEqual(hashlib.sha256((EVIDENCE/name).read_bytes()).hexdigest(),digest)

    def test_replay_all_24_cli_reports_exact(self):
        for run in RUNS:
            folder=EVIDENCE/run
            files=sorted(folder.glob('*.stp'))
            self.assertEqual(len(files),6)
            for path in files:
                for profile in PROFILES:
                    with self.subTest(run=run,file=path.name,profile=profile):
                        expected=(folder/(path.stem+'-'+profile+'.json')).read_bytes()
                        cp=subprocess.run([sys.executable,'-B',str(ROOT/'step_text_audit.py'),str(path),'--profile',profile],
                                          capture_output=True,timeout=45)
                        self.assertEqual((cp.returncode,cp.stderr),(json.loads(expected)['exit_code'],b''))
                        self.assertEqual(cp.stdout.replace(b'\r\n',b'\n') if os.name=='nt' else cp.stdout,expected)

    def test_two_native_summaries_exact(self):
        a,b=[json.loads((EVIDENCE/run/'native-roundtrip.json').read_bytes()) for run in RUNS]
        self.assertEqual(a,b)
        self.assertEqual(len(a['roundtrip']),6)
        self.assertEqual(sum(not row[0]['exact_label_match'] for row in a['roundtrip'].values()),2)
        self.assertTrue(all(len(rows)==1 and rows[0]['volume_mm3']==6000 and rows[0]['valid'] and rows[0]['solids']==1
                            for rows in a['roundtrip'].values()))
