"""Regressions from the 29 December STEP text profile review."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from step_text_audit import audit
from tests.test_step_text_audit import file


CONTROLS = [bytes([n]) for n in (*range(32), 127)]
TOOL = Path(__file__).resolve().parents[1] / 'step_text_audit.py'
PI = 'π'.encode()
MARKER = b";#778=PRIVATE_LABEL(" + PI + b")"
PAGE_QUOTE = b"\\S\\'"


class LexicalBoundaries(unittest.TestCase):
    def assert_product(self, data, rc=0):
        result = audit(data)
        self.assertEqual((result['exit_code'], result['errors']), (rc, []))
        self.assertEqual(result['strings_containing_raw_non_ascii'], 1)
        self.assertEqual(result['raw_non_ascii_bytes'], len(PI))
        self.assertEqual(result['sha256'], hashlib.sha256(data).hexdigest())
        offset = data.index(PI)
        self.assertEqual(result['findings'], [{
            'context': 'string', 'entity_id': '7', 'entity_type': 'PRODUCT',
            'byte_offset': offset, 'raw_byte_count': len(PI),
            'line': 1 + data.count(b'\n', 0, offset),
            'byte_column': offset - data.rfind(b'\n', 0, offset),
        }])
        self.assertNotIn('PRIVATE_LABEL', json.dumps(result))
        return result

    def test_split_comment_close_cannot_hide_legacy_declaration(self):
        source = file(b"#7=PRODUCT('" + PI + b"');")
        # The slash after the second opener belongs to the comment.
        decoy = b"/*/ FILE_DESCRIPTION(('decoy'),'4;1'); /* tail */"
        for control in CONTROLS:
            with self.subTest(control=control):
                data = source.replace(b'HEADER;', b'HEADER;/* *' + control + b'/')
                data = data.replace(b'FILE_NAME', decoy + b'FILE_NAME')
                result = self.assert_product(data, rc=1)
                self.assertEqual((result['implementation_level'], result['effective_profile']),
                                 ('2;1', 'legacy-ascii'))

    def test_split_comment_open_cannot_expose_label(self):
        for control in CONTROLS:
            with self.subTest(control=control):
                comment = b"/" + control + b"* ' */"
                data = file(b"#7=PRODUCT(" + comment + b"'" + MARKER + b"'" + comment + b");", b'4;1')
                self.assert_product(data)

    def test_controls_join_keywords_levels_and_entity_names(self):
        source = file(b"#7=PRODUCT('" + PI + b"');")
        for control in CONTROLS:
            with self.subTest(control=control):
                data = source.replace(b'FILE_DESCRIPTION', b'FILE_DES' + control + b'CRIPTION')
                data = data.replace(b'2;1', b'2;' + control + b'1')
                data = data.replace(b'#7=PRODUCT', b'#' + control + b'7=PRO' + control + b'DUCT')
                self.assert_product(data, rc=1)

    def test_ignored_controls_still_interrupt_physical_utf8(self):
        data = file(b"#7=PRODUCT('\xcf\x00\t\r\n\x7f\x80');", b'4;1')
        result = audit(data)
        a, b = data.index(b'\xcf'), data.index(b'\x80')
        self.assertEqual(result['errors'], [f'invalid_UTF8_at_byte_{a}'])
        self.assertEqual(result['exit_code'], 2)
        self.assertEqual(result['strings_containing_raw_non_ascii'], 1)
        self.assertEqual([(f['byte_offset'], f['raw_byte_count'], f['context'])
                          for f in result['findings']], [(a, 1, 'string'), (b, 1, 'string')])
        self.assertEqual(result['findings'][1]['byte_column'], 2)

    def test_page_apostrophes_and_adjacent_directives_keep_label_opaque(self):
        for prefix in (b'', b"\\\\", b"''", b"\\N\\", b"\\F\\", b"\\PA\\",
                       b"\\X2\\0041\\X0\\", b"\\X4\\00000041\\X0\\"):
            with self.subTest(prefix=prefix):
                escape = prefix + PAGE_QUOTE
                value = b'begin' + escape + MARKER + escape + b'end'
                self.assert_product(file(b"#7=PRODUCT('" + value + b"');", b'4;1'))

    def test_page_argument_before_closing_quote_in_description(self):
        for code in range(0x20, 0x7f):
            with self.subTest(code=code):
                description = b"('\\S\\" + bytes([code]) + b"')"
                result = audit(file(description=description))
                self.assertEqual((result['exit_code'], result['implementation_level']), (0, '2;1'))

    def test_backslash_pairs_and_doubled_apostrophes_in_description(self):
        for value in (rb"\\S\\", rb"\S\\", b"\\\\" + PAGE_QUOTE, PAGE_QUOTE + b"''"):
            with self.subTest(value=value):
                data = file(description=b"('" + value + b"')")
                self.assertEqual(audit(data)['exit_code'], 0)
        broken = file(description=b"('" + b"\\\\" + PAGE_QUOTE + b")")
        result = audit(broken)
        self.assertEqual(result['exit_code'], 2)
        self.assertIsNone(result['implementation_level'])

    def test_page_and_control_bytes_straddling_read_boundary(self):
        escape = b"\\\x00S\t\\\x7f'"
        data = file(b"#7=PRODUCT('" + escape + MARKER + escape + b"');", b'4;1')
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'boundary.stp'
            for cut in range(1, len(escape)):
                with self.subTest(cut=cut):
                    padding = b' ' * (65536 - data.index(escape) - cut)
                    expected = self.assert_product(padding + data)
                    path.write_bytes(padding + data)
                    cp = subprocess.run([sys.executable, '-B', str(TOOL), str(path)],
                                        capture_output=True, timeout=30)
                    self.assertEqual((cp.returncode, cp.stderr), (0, b''))
                    self.assertEqual(json.loads(cp.stdout), expected)

    def test_unclosed_page_string_does_not_resume_entity_extraction(self):
        result = audit(file(b"#7=PRODUCT('x" + PAGE_QUOTE + MARKER + b");"))
        self.assertEqual(result['exit_code'], 2)
        self.assertIn('unterminated_quoted_token', result['errors'])
        self.assertNotIn('PRIVATE_LABEL', json.dumps(result))

    def test_only_whole_print_controls_disappear_from_level(self):
        self.assertEqual(audit(file(level=b"4;\\F\\\\N\\1"))['implementation_level'], '4;1')
        for level in (b"4;\\\\F\\\\1", b"4;\\F\\N\\\\1"):
            with self.subTest(level=level):
                result = audit(file(level=level))
                self.assertIsNone(result['implementation_level'])
                self.assertEqual(result['exit_code'], 2)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux address-space limit')
    def test_normalization_memory_error_has_clean_json(self):
        import resource

        def limit():
            cap = 240 * 1024**2
            resource.setrlimit(resource.RLIMIT_AS, (cap, cap))

        # The input fits under the cap, but a second 128 MiB buffer cannot.
        head, tail = file(b'/*PAD*/').split(b'PAD')
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'large.stp'
            with path.open('wb') as stream:
                stream.write(head)
                stream.seek(128 * 1024**2 - len(tail))
                stream.write(tail)
            cp = subprocess.run([sys.executable, '-B', str(TOOL), str(path)],
                                capture_output=True, timeout=45, preexec_fn=limit)
        self.assertEqual((cp.returncode, cp.stderr), (2, b''))
        self.assertEqual(json.loads(cp.stdout), {
            'status': 'inconclusive', 'exit_code': 2, 'errors': ['MemoryError'],
        })


class SectionBoundaries(unittest.TestCase):
    def test_known_header_records_must_be_in_order(self):
        lines = file().splitlines(keepends=True)
        for a, b in ((2, 3), (3, 4)):
            with self.subTest(records=(a, b)):
                swapped = lines.copy()
                swapped[a], swapped[b] = lines[b], lines[a]
                self.assertEqual(audit(b''.join(swapped))['exit_code'], 2)

    def test_bare_statements_between_sections_are_inconclusive(self):
        source = file(b"#7=PRODUCT('" + PI + b"');", b'4;1')
        for marker in (b'', b"FILE_DESCRIPTION(('decoy'),'4;1');DATA;",
                       b'ANCHOR;ENDSEC;' + PI + b'DATA;', b'DATA garbage !@#;',
                       b"DATA('a',());", b"DATA('a',('S')) junk;"):
            with self.subTest(marker=marker):
                result = audit(source.replace(b'DATA;', marker))
                self.assertEqual(result['exit_code'], 2)
                self.assertIn('no_basic_part21_envelope', result['errors'])

    def test_multiple_named_data_sections_still_work(self):
        sections = b"DATA('a" + PAGE_QUOTE + b"',('S'));ENDSEC;DATA /* gap */ ('b',('S','T'));"
        data = file().replace(b'DATA;', sections)
        self.assertEqual(audit(data)['exit_code'], 0)

    def test_redundant_data_terminator_still_requires_a_final_endsec(self):
        data = file(b"ENDSEC;#7=PRODUCT('" + PI + b"');")
        result = audit(data)
        self.assertEqual(result['exit_code'], 1)
        self.assertIsNone(result['findings'][0]['entity_type'])
        self.assertEqual(audit(data.replace(b'\nENDSEC;\nEND-', b'\nEND-'))['exit_code'], 2)
