#!/usr/bin/env python3
"""2권 원고(REV02)로 아카데미 강좌 windows-intrusion-detection을 만든다.

  python contents/scripts/course-from-book2.py --book ../../HI2/hack_ir_with_wazuh_book_2

- 강의 페이지(lesson.json slides)는 book2_chapterNN.py에 적은 내용이다. 명령·검색식은 원고의 같은 번호 블록을 쓴다.
- 해설(explanation.json)은 원고의 절 블록을 그대로 쓴다. 절이 여럿이면 두 번째 절부터 절 제목을 h 블록으로 넣는다.
- 그림은 sha256 이름으로 assets/에 복사하고 course.json assets에 등록한다.
- 강좌 디렉터리는 매번 새로 만든다. module.json에서는 이 강좌의 항목만 바꾸고 나머지 항목은 그대로 둔다.
"""
import argparse
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import book2_chapter01
import book2_chapter02
import book2_chapter03
import book2_chapter04
import book2_chapter05
import book2_chapter06
import book2_chapter07
import book2_chapter08
import book2_chapter09
import book2_chapter10
import book2_chapter11
import book2_chapter12
import book2_chapter13
import book2_appendix

ROOT = Path(__file__).resolve().parents[1]
CID = 'windows-intrusion-detection'
PKG = ROOT / 'academy' / CID
CHAPTERS = [('volume02-chapter01.json', book2_chapter01), ('volume02-chapter02.json', book2_chapter02),
            ('volume02-chapter03.json', book2_chapter03), ('volume02-chapter04.json', book2_chapter04),
            ('volume02-chapter05.json', book2_chapter05),
            ('volume02-chapter06.json', book2_chapter06),
            ('volume02-chapter07.json', book2_chapter07),
            ('volume02-chapter08.json', book2_chapter08),
            ('volume02-chapter09.json', book2_chapter09),
            ('volume02-chapter10.json', book2_chapter10),
            ('volume02-chapter11.json', book2_chapter11),
            ('volume02-chapter12.json', book2_chapter12),
            ('volume02-chapter13.json', book2_chapter13),
            ('volume02-appendix.json', book2_appendix)]
BOX_TITLE = {'field': '현장 메모', 'predict': '먼저 예측하기', 'blind': '보이지 않는 것'}
COURSE = {
    'schema_version': 'xoc.academy/0.1.0',
    'id': CID,
    'version': '0.14.0',
    'title': 'Windows 침해 탐지와 통합 보안관제',
    'subtitle': 'Wazuh · Windows 이벤트 로그와 Sysmon',
    'description': 'Windows 이벤트 로그부터 Wazuh 경보까지. 원본 기록과 경보를 대조하며 Windows 침해를 탐지합니다.',
    'author': '전두용',
    'commercial': False,
    'minimum_tier': 'community',
    'review_status': 'pending-content-review',
    # 강좌 화면 머리 그림과 카탈로그 카드 표시. 검색식은 1장 Q01-01·Q01-03이다.
    'banner': {
        'kicker': 'CORE BUNDLE / WINDOWS',
        'label': 'WINDOWS EVENT LOG',
        'panel': 'WAZUH · DISCOVER',
        'lines': [['agent.name', ': "office-win01"'], ['rule.id', ': "62154"']],
        'footer': 'event → archives → alert',
        'mark': 'WIN 11',
        'card': 'WINDOWS',
    },
}


def dump(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n', encoding='utf-8', newline='\n')


def section_key(title):
    head = title.split()[0]
    return title if title.endswith('정리') else head


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--book', type=Path, required=True)
    a = ap.parse_args()
    book = a.book.resolve()
    commit = subprocess.run(['git', '-C', str(book), 'rev-parse', 'HEAD'], capture_output=True, text=True, check=True).stdout.strip()

    if PKG.exists():
        shutil.rmtree(PKG)
    (PKG / 'assets').mkdir(parents=True)
    assets = {}

    def asset(path, span):
        raw = (book / path).read_bytes()
        if not raw.startswith(b'\x89PNG\r\n\x1a\n'):
            raise SystemExit('PNG만 받습니다: ' + path)
        sha = hashlib.sha256(raw).hexdigest()
        name = sha + '.png'
        (PKG / 'assets' / name).write_bytes(raw)
        info = assets.setdefault(name, {'sha256': sha, 'bytes': len(raw), 'source_pages': []})
        info['source_pages'] = sorted(set(info['source_pages']) | set(span))
        return name

    lessons, source_lessons, page_no = [], [], 0
    for filename, chapter in CHAPTERS:
        manuscript = json.loads((book / 'manuscript' / 'REV02' / filename).read_text(encoding='utf-8'))
        pages = manuscript['pages']
        commands = {b['id']: b for pg in pages for b in pg.get('blocks', []) if b['type'] in ('command', 'query') and b.get('id')}
        for les in chapter.LESSONS:
            first = page_no + 1
            page_no += len(les['slides'])
            span = list(range(first, page_no + 1))

            def block(b, span=span):
                b = dict(b)
                if b['type'] == 'ref':
                    src = commands[b['id']]
                    out = {k: src[k] for k in ('type', 'id', 'where', 'purpose', 'text', 'result') if k in src}
                    out.update(b['override'])
                    return out
                if b['type'] == 'image':
                    b['asset'] = asset(b['path'], span)
                elif b['type'] == 'link':
                    return {'type': 'p', 'text': f"[{b['text']}]({b['url']})"}
                elif b['type'] == 'box' and 'title' not in b:
                    b['title'] = BOX_TITLE.get(b.get('kind', ''), '')
                return b

            slides = []
            for n, blocks in enumerate(les['slides']):
                slides.append({'page': first + n, 'title': blocks[0]['text'], 'blocks': [block(b) for b in blocks]})

            picks = []
            for key in les['sections']:
                idx = next((i for i, pg in enumerate(pages) if section_key(pg['title']) == key), None)
                if idx is None:
                    raise SystemExit(f'절 {key}이 {filename}에 없습니다')
                picks.append((idx, pages[idx]))
            explanation = []
            for n, (idx, pg) in enumerate(picks):
                if n:
                    explanation.append({'type': 'h', 'text': pg['title']})
                explanation.extend(block(b) for b in pg.get('blocks', []))
            title = picks[0][1]['title'] if len(picks) == 1 else picks[0][1]['title'] + ' 외'
            source = {'file': filename, 'section_index': picks[0][0], 'revision': 'REV02', 'mapping_status': 'reviewed',
                      'sections': les['sections']}

            missions = []
            for m in les['missions']:
                if not set(m['pages']) <= set(span):
                    raise SystemExit(f"{m['id']}: 실습 안내의 쪽이 차시 범위 {first}-{page_no} 밖입니다")
                missions.append({'id': m['id'], 'title': m['title'], 'instruction': m['instruction'], 'source_pages': m['pages'],
                                 'required_fields': ['input', 'output_or_screenshot', 'interpretation'],
                                 'evaluation': 'self-record', 'response_field': m['response_field'],
                                 'response_label': m['response_label']})

            base = PKG / 'lessons' / les['id']
            dump(base / 'lesson.json', {'id': les['id'], 'title': les['title'], 'source_pages': [first, page_no], 'slides': slides})
            dump(base / 'explanation.json', {'title': title, 'kind': 'body', 'blocks': explanation, 'break': False,
                                             'level': 'section', 'source': source})
            dump(base / 'missions.json', missions)
            lessons.append({'id': les['id'], 'title': les['title'], 'section': chapter.SECTION,
                            'source_pages': [first, page_no], 'missions': len(missions)})
            source_lessons.append({'lesson_id': les['id'], 'slides': [first, page_no],
                                   'explanation': {k: source[k] for k in ('file', 'section_index', 'revision', 'mapping_status', 'sections')}})

    dump(PKG / 'course.json', COURSE | {'public_pages': page_no, 'lessons': lessons, 'assets': dict(sorted(assets.items()))})
    dump(PKG / 'source-map.json', {
        'schema_version': 'xoc.content-source/0.1.0',
        'approved_slide_range': [1, page_no],
        'slides_source': 'manuscript REV02에서 줄여 쓴 강의 페이지(contents/scripts/book2_chapterNN.py)',
        'manuscript_repository': 'https://github.com/mrgrit/hack_ir_with_wazuh_book_2',
        'manuscript_commit': commit,
        'manuscript_directory': 'manuscript/REV02',
        'lessons': source_lessons})

    module = ROOT / 'module.json'
    data = json.loads(module.read_text(encoding='utf-8'))
    prefix = f'academy/{CID}/'
    files = {k: v for k, v in data['files'].items() if not k.startswith(prefix)}
    for p in sorted(PKG.rglob('*')):
        if p.is_file():
            files[p.relative_to(ROOT).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    data['files'] = dict(sorted(files.items()))
    module.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n', encoding='utf-8', newline='\n')
    print(json.dumps({'course': CID, 'lessons': len(lessons), 'pages': page_no,
                      'missions': sum(x['missions'] for x in lessons), 'assets': len(assets), 'manuscript_commit': commit[:7]}))


if __name__ == '__main__':
    main()
