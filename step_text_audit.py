#!/usr/bin/env python3
"""Read-only Part 21 raw-byte compatibility audit, not an EXPRESS validator."""
from __future__ import annotations
import argparse
import codecs
import hashlib
import io
import json
import re
import sys
from pathlib import Path

# 1/2: legacy first-edition implementations; 3: second edition/compatibility.
OLD = {b'1', b'2', b'3', b'1;1', b'2;1', b'3;1', b'3;2'}
MODERN = {b'4;1', b'4;2', b'4;3'}
# Part 21 §§5.2, 5.6: ignore ASCII controls even inside tokens. Only space
# separates tokens as whitespace. Keep the raw stream for all measurements.
CONTROL_BYTES = bytes(range(32)) + b'\x7f'
CONTROL_RUN = re.compile(b'[' + CONTROL_BYTES + b']+')
PRINT_CONTROLS = (b'\\N\\', b'\\F\\')
ENTITY = rb'#(?P<id>[0-9]+) *= *(?P<type>[A-Za-z_][A-Za-z_0-9]*)'
OPEN_PAREN = re.compile(rb' *\(')
TOKEN = re.compile(rb"/\*|[<>'\"]|\\[NF]\\|;|" + ENTITY +
                   rb"|[A-Za-z_][A-Za-z_0-9-]*|[^\x00-\x7f]+| +|.")
STRING_TOKEN = re.compile(
    rb"''|\\\\|"                      # doubled apostrophe or reverse solidus
    rb"\\S\\[\x20-\x7e]|"             # PAGE consumes even an apostrophe or backslash
    rb"\\(?:[NF]|P[A-I]|X[024]?)\\|"  # consume the trailing slash before the next directive
    rb"'"                             # only a lone apostrophe ends a string
)
RAW = re.compile(rb'[^\x00-\x7f]+')
MAX_BYTES = 256 * 1024 * 1024
CHUNK_BYTES = 64 * 1024
MAX_CONTEXT_BYTES = 128

class RawOffsets:
    """Monotone logical-to-physical cursor; no per-byte offset table."""
    def __init__(self, raw):
        self.runs = CONTROL_RUN.finditer(raw)
        self.next = next(self.runs, None)
        self.logical = raw.translate(None, CONTROL_BYTES) if self.next is not None else raw
        self.removed = 0

    def at(self, logical_offset):
        while self.next is not None and self.next.start() - self.removed <= logical_offset:
            self.removed += self.next.end() - self.next.start()
            self.next = next(self.runs, None)
        return logical_offset + self.removed

def _utf8_error(data):
    decoder = codecs.getincrementaldecoder('utf-8')('strict')
    for pos in range(0, len(data), CHUNK_BYTES):
        pending = len(decoder.getstate()[0])
        try:
            decoder.decode(data[pos:pos+CHUNK_BYTES], final=False)
        except UnicodeDecodeError as exc:
            return pos - pending + exc.start
    pending = len(decoder.getstate()[0])
    try:
        decoder.decode(b'', final=True)
    except UnicodeDecodeError as exc:
        return len(data) - pending + exc.start
    return None

def _quoted_end(data: bytes, start: int, quote: bytes) -> int | None:
    if quote == b'"':
        end = data.find(quote, start + 1)
        return end + 1 if end >= 0 else None
    # Consume escapes left to right so a literal backslash cannot start PAGE.
    for token in STRING_TOKEN.finditer(data, start + 1):
        if token[0] == b"'":
            return token.end()
    return None

def _string_parameters(body, pos, stop, *, list_first):
    """FILE_DESCRIPTION and named DATA take a string and a nonempty string
    list in opposite orders. Return only the bounds of the single string."""
    def skip():
        nonlocal pos
        while pos < stop:
            if body[pos:pos+1] == b' ':
                pos += 1
            elif body[pos:pos+3] in PRINT_CONTROLS:
                pos += 3
            elif body.startswith(b'/*', pos):
                end = body.find(b'*/', pos+2, stop)
                if end < 0:
                    return False
                pos = end+2
            else:
                break
        return True

    def punctuation(value):
        nonlocal pos
        if not skip() or pos >= stop or body[pos:pos+1] != value:
            return False
        pos += 1
        return True

    def quoted():
        nonlocal pos
        if not skip() or pos >= stop or body[pos:pos+1] != b"'":
            return None
        start = pos
        end = _quoted_end(body, start, b"'")
        if end is None or end > stop:
            return None
        pos = end
        return start+1, end-1

    def string_list():
        if not punctuation(b'(') or quoted() is None:
            return False
        while punctuation(b','):
            if quoted() is None:
                return False
        return punctuation(b')')

    if not punctuation(b'('):
        return None
    if list_first and not (string_list() and punctuation(b',')):
        return None
    scalar = quoted()
    if scalar is None:
        return None
    if not list_first and not (punctuation(b',') and string_list()):
        return None
    if not punctuation(b')') or not skip() or pos != stop:
        return None
    return scalar

def _description_level(body: bytes, pos: int, stop: int) -> bytes | None:
    level = _string_parameters(body, pos, stop, list_first=True)
    if level is None:
        return None
    start, end = level
    if end-start > MAX_CONTEXT_BYTES:
        return None
    # Ignore whole print controls only. Any other escape (including a
    # doubled backslash) rules out a literal implementation level.
    value = bytearray()
    while start < end:
        if body[start] in b'0123456789;':
            value.append(body[start])
            start += 1
        elif body[start:start+3] in PRINT_CONTROLS:
            start += 3
        else:
            return None
    return bytes(value)

def _entity_field(token, name):
    start, end = token.span(name)
    return token[name].decode('ascii') if end - start <= MAX_CONTEXT_BYTES else None

def audit(data: bytes, profile: str = 'declared', max_findings: int = 100) -> dict:
    if profile not in ('declared', 'legacy-ascii') or max_findings < 0:
        raise ValueError('invalid options')
    findings, errors, levels = [], [], []
    nraw = nbytes = raw_strings = 0
    last = 0; line = 1; last_nl = -1
    raw_iter = iter(RAW.finditer(data))
    raw = next(raw_iter, None)

    def consume(end, context, entity, statement):
        nonlocal raw, nraw, nbytes, last, line, last_nl
        found = False
        while raw is not None and raw.start() < end:
            i = raw.start(); size = raw.end() - i
            found = True; nraw += 1; nbytes += size
            if len(findings) < max_findings:
                count = data.count(b'\n', last, i)
                if count:
                    last_nl = data.rfind(b'\n', last, i)
                    line += count
                last = i
                findings.append({'byte_offset': i, 'line': line, 'byte_column': i-last_nl,
                                 'raw_byte_count': size, 'context': context,
                                 'entity_id': entity, 'entity_type': statement})
            raw = next(raw_iter, None)
        return found

    err = _utf8_error(data)
    if err is not None:
        errors.append(f'invalid_UTF8_at_byte_{err}' if max_findings else 'invalid_UTF8')
    offsets = RawOffsets(data)
    logical = offsets.logical
    state = 'start'
    envelope_ok = True
    header_ok = True
    header_ended = False
    seen_header = False
    start_seen = False
    end_seen = False
    last_section = -1
    section_order = {b'ANCHOR':0, b'REFERENCE':1, b'DATA':2}
    special = {b'ISO-10303-21', b'HEADER', b'ENDSEC', b'END-ISO-10303-21', *section_order}
    header_order = {b'FILE_DESCRIPTION':0, b'FILE_NAME':1, b'FILE_SCHEMA':2}
    last_header = -1
    outside_sections = ('start', 'before_header', 'after_header', 'end')
    pos = 0
    head = None
    head_end = 0
    extra = False
    current_id = current_type = None
    while (m := TOKEN.search(logical, pos)) is not None:
        i, pos = m.span()
        # Avoid allocating an unbounded entity or identifier merely to classify it.
        piece = bytes(logical[i:pos]) if pos-i <= MAX_CONTEXT_BYTES else None
        context = 'outside_quoted_token'
        if piece == b'/*':
            end = logical.find(b'*/', pos)
            if end < 0:
                errors.append('unterminated_comment'); pos = len(logical)
            else:
                pos = end+2
            consume(offsets.at(pos), 'comment', current_id, current_type)
            continue
        if logical[i] == 0x20 or piece in PRINT_CONTROLS:
            continue
        if piece == b';':
            if head in special:
                if head == b'ISO-10303-21' and state == 'start' and not extra:
                    start_seen = True; state = 'before_header'
                elif head == b'HEADER' and state == 'before_header' and not extra:
                    seen_header = True; state = 'header'
                elif head == b'ENDSEC' and not extra and state in ('header','data','anchor','reference'):
                    if state == 'header':
                        header_ended = True
                    state = 'after_header'
                elif head in section_order and state == 'after_header':
                    if extra and (head != b'DATA' or
                                  _string_parameters(logical, head_end, i, list_first=False) is None):
                        envelope_ok = False
                    order = section_order[head]
                    if order < last_section or (order == last_section and head != b'DATA'):
                        envelope_ok = False
                    last_section = order
                    state = head.decode('ascii').lower()
                elif head == b'END-ISO-10303-21' and state == 'after_header' and not extra:
                    end_seen = True; state = 'end'
                else:
                    envelope_ok = False
                    if state in ('start','before_header','header'):
                        header_ok = False
            elif state == 'header' and head == b'FILE_DESCRIPTION':
                if len(levels) < 2:
                    levels.append(_description_level(logical, head_end, i))
            elif state == 'header' and head is not None and not extra:
                header_ok = False
            elif state in outside_sections and head is not None:
                envelope_ok = False
            head = None; extra = False
            current_id = current_type = None
            continue
        # All contents of quotes, comments and URI/anchor tokens are opaque.
        # A leading BOM or non-ASCII token still contributes to raw counts, but
        # cannot impersonate a section marker or a header property.
        nonascii = logical[i] >= 128
        if head is None and not nonascii:
            head = piece if piece is not None else b'<long-token>'
            head_end = pos
            if state == 'header' and head in header_order:
                if header_order[head] <= last_header:
                    header_ok = False
                last_header = header_order[head]
                current_type = head.decode('ascii')
            elif m.start('id') >= 0 and OPEN_PAREN.match(logical, pos):
                if state == 'data':
                    current_id = _entity_field(m, 'id')
                    current_type = _entity_field(m, 'type')
                elif state == 'after_header' and last_section == section_order[b'DATA']:
                    # Tolerate a redundant ENDSEC within DATA. Omit uncertain
                    # context and still require a closing ENDSEC after the entity.
                    state = 'data'
        elif head is not None:
            if state == 'header':
                if (not extra and head not in special and piece != b'(') or piece in special or piece in header_order:
                    header_ok = False
            extra = True
        elif state in outside_sections:
            envelope_ok = False
        if piece in (b"'", b'"'):
            end = _quoted_end(logical, i, piece)
            if end is None:
                errors.append('unterminated_quoted_token'); end = len(logical)
            pos = end
            context = 'string' if piece == b"'" else 'binary_literal'
        elif piece == b'<':
            end = logical.find(b'>', pos)
            if end < 0:
                errors.append('unterminated_uri'); pos = len(logical)
            else:
                pos = end+1
            context = 'uri'
        if consume(offsets.at(pos), context, current_id, current_type) and context == 'string':
            raw_strings += 1
    consume(len(data), 'outside_quoted_token', None, None)
    if not (start_seen and seen_header and end_seen and envelope_ok and head is None):
        errors.append('no_basic_part21_envelope')
    level = levels[0] if len(levels) == 1 and header_ok and header_ended else None
    if level not in OLD | MODERN:
        errors.append('missing_or_unrecognized_implementation_level')
    legacy = profile == 'legacy-ascii' or level in OLD
    # Raw UTF-8 is legitimate with modern implementation levels; ASCII-only is
    # a deliberately stricter receiving-tool profile, not a universal requirement.
    mismatch = nbytes > 0 and legacy
    if errors: status, rc = 'inconclusive', 2
    elif mismatch: status, rc = 'raw_non_ascii_under_ascii_profile', 1
    else: status, rc = 'no_raw_byte_profile_mismatch', 0
    return {'schema_version':1, 'sha256':hashlib.sha256(data).hexdigest(), 'file_size':len(data),
            'implementation_level':level.decode('ascii') if level in OLD | MODERN else None,
            'requested_profile':profile, 'effective_profile':'legacy-ascii' if legacy else 'modern-utf8' if level in MODERN else 'unknown',
            'status':status, 'exit_code':rc, 'raw_non_ascii_bytes':nbytes,
            'raw_non_ascii_spans':nraw, 'strings_containing_raw_non_ascii':raw_strings,
            'findings':findings, 'omitted_findings':nraw-len(findings), 'errors':errors,
            'scope':'Raw-byte profile only; no EXPRESS, geometry, escaped string validity, or receiver compatibility certification.'}

def main(argv=None) -> int:
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('file',type=Path); ap.add_argument('--profile',choices=('declared','legacy-ascii'),default='declared')
    ap.add_argument('--max-findings',type=int,default=100)
    args=ap.parse_args(argv)
    if args.max_findings < 0: ap.error('--max-findings must be >=0')
    try:
        if args.file.stat().st_size > MAX_BYTES: raise ValueError('file exceeds 256 MiB limit')
        # Use bytes for lexical translation. A failed bytearray.translate()
        # allocation can emit an extra interpreter diagnostic on stderr.
        with args.file.open('rb') as stream, io.BytesIO() as buffer:
            while chunk := stream.read(CHUNK_BYTES):
                if buffer.tell() + len(chunk) > MAX_BYTES:
                    raise ValueError('file exceeds 256 MiB limit')
                buffer.write(chunk)
            data = buffer.getvalue()
        report=audit(data,args.profile,args.max_findings)
        output = json.dumps(report,sort_keys=True,indent=2,ensure_ascii=True)
    except (OSError,ValueError,MemoryError) as exc:
        print(json.dumps({'status':'inconclusive','exit_code':2,'errors':[type(exc).__name__]},sort_keys=True)); return 2
    try:
        print(output)
    except BrokenPipeError:
        return 2
    return report['exit_code']
if __name__=='__main__': sys.exit(main())
