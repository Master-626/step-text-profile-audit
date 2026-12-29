import json
import random
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from step_text_audit import audit

BASE=Path(__file__).resolve().parents[1]
FIX=BASE/'evidence/native-run-1'

def file(body=b"#7=PRODUCT('box','box','',(#8));",level=b'2;1',description=b"('TEST')"):
    return (b'ISO-10303-21;\nHEADER;\nFILE_DESCRIPTION('+description+b",'"+level+b"');\n"
            b'FILE_NAME(\'file\');\nFILE_SCHEMA((\'AUTOMOTIVE_DESIGN\'));\nENDSEC;\nDATA;\n'+body+b'\nENDSEC;\nEND-ISO-10303-21;\n')

class ProfileTests(unittest.TestCase):
    def test_ascii_old(self): self.assertEqual(audit(file())['exit_code'],0)
    def test_raw_unicode_old(self):
        d=audit(file("#7=PRODUCT('连接板','π','',(#8));".encode()))
        self.assertEqual((d['exit_code'],d['raw_non_ascii_bytes'],d['strings_containing_raw_non_ascii']),(1,11,2))
        self.assertEqual(d['findings'][0]['entity_id'],'7')
        self.assertEqual(d['findings'][0]['entity_type'],'PRODUCT')
    def test_modern_declared(self): self.assertEqual(audit(file("#1=P('零件');".encode(),b'4;1'))['exit_code'],0)
    def test_modern_strict(self): self.assertEqual(audit(file("#1=P('零件');".encode(),b'4;1'),'legacy-ascii')['exit_code'],1)
    def test_3_1_is_legacy(self): self.assertEqual(audit(file(b"#1=P('\xcf\x80');",b'3;1'))['exit_code'],1)
    def test_3_2_is_legacy(self): self.assertEqual(audit(file(b"#1=P('\xcf\x80');",b'3;2'))['exit_code'],1)
    def test_modern_other_classes(self):
        for level in (b'4;2',b'4;3'):
            self.assertEqual(audit(file(b"#1=P('\xcf\x80');",level))['exit_code'],0)
    def test_escaped_blocks(self): self.assertEqual(audit(file(rb"#1=P('\X2\4E2D6587\X0\','\X4\0001F600\X0\');"))['exit_code'],0)
    def test_doubled_apostrophe(self):
        d=audit(file("#33=PRODUCT('it''s 中; #42=OTHER( )','ok');".encode()))
        self.assertEqual(d['findings'][0]['entity_id'],'33'); self.assertEqual(d['strings_containing_raw_non_ascii'],1)
    def test_comment_ignored_as_syntax(self):
        d=audit(file(b"/* #23=FAKE(' "+'中文'.encode()+b"; */ #7=PRODUCT('ok');"))
        self.assertEqual(d['findings'][0]['context'],'comment'); self.assertIsNone(d['findings'][0]['entity_id'])
        self.assertEqual(d['strings_containing_raw_non_ascii'],0)
    def test_fake_header_in_comment_or_value(self):
        d=audit(file(b"#3=P('FILE_DESCRIPTION((''fake''),''4;1'')');",description=b"(/* FILE_DESCRIPTION(('fake'),'4;1'); */ 'ok')"))
        self.assertEqual(d['implementation_level'],'2;1')
    def test_multi_description(self):
        self.assertEqual(audit(file(description=b"('one;two', /* hello */ 'it''s ok')"))['exit_code'],0)
    def test_raw_in_description_not_leaked(self):
        data=file(description="('私密信息')".encode()); d=audit(data)
        self.assertEqual(d['findings'][0]['entity_type'],'FILE_DESCRIPTION')
        self.assertNotIn('私密信息',json.dumps(d,ensure_ascii=False))
    def test_invalid_utf8(self):
        d=audit(file(b"#1=P('\xe4\xb8\n\xad');")); self.assertEqual(d['exit_code'],2)
        self.assertTrue(any(x.startswith('invalid_UTF8_at_byte_') for x in d['errors']))
        self.assertEqual(d['raw_non_ascii_bytes'],3)
    def test_unknown_level(self): self.assertEqual(audit(file(level=b'9;9'))['exit_code'],2)
    def test_missing_description(self):
        self.assertEqual(audit(file().replace(b"FILE_DESCRIPTION(('TEST'),'2;1');\n",b''))['exit_code'],2)
    def test_duplicate_description(self):
        self.assertEqual(audit(file().replace(b'HEADER;',b"HEADER; FILE_DESCRIPTION(('x'),'4;1');"))['exit_code'],2)
    def test_missing_envelope_end(self):
        self.assertEqual(audit(file(body=b"#1=P('END-ISO-10303-21;');").replace(b'\nEND-ISO-10303-21;\n',b'\n'))['exit_code'],2)
    def test_unclosed_quote(self): self.assertEqual(audit(file(b"#1=P('bad);"))['exit_code'],2)
    def test_unclosed_comment(self): self.assertEqual(audit(file(b'/* bad'))['exit_code'],2)
    def test_crlf_locations(self):
        b=file("#5=P('中');".encode()).replace(b'\n',b'\r\n'); d=audit(b); f=d['findings'][0]
        i=f['byte_offset']; self.assertEqual(f['line'],b[:i].count(b'\n')+1); self.assertEqual(f['byte_column'],i-b.rfind(b'\n',0,i))
    def test_limit_findings(self):
        d=audit(file("#1=P('中_文_π');".encode()),max_findings=1); self.assertEqual(len(d['findings']),1); self.assertEqual(d['omitted_findings'],2); self.assertEqual(d['raw_non_ascii_bytes'],8)
    def test_scan_all_bytes_independent_count(self):
        rng=random.Random(20261227)
        for _ in range(100):
            words=[rng.choice(['甲','乙','π','🍵',"''",'abc',';','#1=P','_', ' ']) for i in range(20)]
            b=file(("#7=P('"+''.join(words)+"');").encode())
            self.assertEqual(audit(b)['raw_non_ascii_bytes'],sum(x>=128 for x in b))
    def test_cli_exit_json(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'private_name.stp'; data=file(b"#1=P('\xcf\x80');"); p.write_bytes(data)
            cp=subprocess.run([sys.executable,str(BASE/'step_text_audit.py'),str(p)],capture_output=True,text=True)
            self.assertEqual(cp.returncode,1); self.assertEqual(json.loads(cp.stdout)['exit_code'],1); self.assertEqual(data,p.read_bytes()); self.assertNotIn('private_name',cp.stdout)
    def test_cli_missing_file(self):
        with tempfile.TemporaryDirectory() as t:
            cp=subprocess.run([sys.executable,str(BASE/'step_text_audit.py'),str(Path(t)/'not-there')],capture_output=True,text=True)
            self.assertEqual(cp.returncode,2); self.assertEqual(json.loads(cp.stdout)['status'],'inconclusive')
    def test_native_cases(self):
        expected={'native-unicode.stp':(1,1,46),'native-ascii.stp':(0,0,0),'derived-escaped.stp':(0,0,0),'derived-modern-header.stp':(0,1,46),'native-long-unicode.stp':(2,2,240),'native-ascii-apostrophe.stp':(0,0,0)}
        for name,(default,strict,nbytes) in expected.items():
            b=(FIX/name).read_bytes()
            self.assertEqual(audit(b)['exit_code'],default,name); self.assertEqual(audit(b,'legacy-ascii')['exit_code'],strict,name)
            self.assertEqual(audit(b)['raw_non_ascii_bytes'],nbytes,name)
    def test_native_geometry_and_label_evidence(self):
        d=json.loads((FIX/'native-roundtrip.json').read_text(encoding='utf8'))
        self.assertEqual(d['occt_version'],'7.8.1')
        self.assertEqual(sum(not items[0]['exact_label_match'] for items in d['roundtrip'].values()),2)
        self.assertTrue(all(len(items)==1 and items[0]['volume_mm3']==6000 and items[0]['valid'] for items in d['roundtrip'].values()))

if __name__=='__main__': unittest.main()
