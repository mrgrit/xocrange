#!/usr/bin/env python3
"""교재 REV05의 절(들)을 아카데미 차시 해설(explanation.json)로 옮긴다.

  python contents/scripts/explanation-from-book.py --book ../hack_ir_with_wazuh_book_1 \
      --chapter 5 --sections 5.7 --lesson case-02

- 교재 절 JSON(manuscript/REV05/volume01-chapterNN.json)의 blocks를 그대로 쓴다(렌더러가 p·list·table·image·
  code/command/query·h·box를 그린다). 절이 여럿이면 차례로 잇고 두 번째 절부터 절 제목을 h 블록으로 넣는다.
- 그림(image.path)은 PNG만 받는다. sha256 이름으로 assets/에 복사하고 course.json assets에 등록한다
  (source_pages = 그 차시의 원본 쪽 범위). JPG 그림은 PNG로 바꿔 넣는다.
- box(kind=field/predict/blind)는 렌더러의 title로 이름을 붙인다.
- source-map.json과 explanation.json의 source를 REV05로 바꾼다.
고친 뒤에는 content-module.py sync-preview → manifest → scripts/verify-contents.py 를 실행한다.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "academy" / "wazuh-threat-hunting"
BOX_TITLE = {"field": "현장 메모", "predict": "먼저 예측하기", "blind": "보이지 않는 것"}


def write(path, data):
    """원래 파일의 들여쓰기(1칸·2칸)를 따른다 — diff를 작게."""
    indent = 2
    if path.exists():
        lines = path.read_text(encoding="utf-8").splitlines()
        if len(lines) > 1:
            indent = len(lines[1]) - len(lines[1].lstrip(" ")) or 2
    path.write_text(json.dumps(data, ensure_ascii=False, indent=indent) + "\n", encoding="utf-8", newline="\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--book", type=Path, required=True)
    ap.add_argument("--chapter", type=int, required=True)
    ap.add_argument("--sections", nargs="+", required=True, help="절 번호, 예: 5.7")
    ap.add_argument("--lesson", required=True)
    a = ap.parse_args()

    src = a.book / "manuscript" / "REV05" / f"volume01-chapter{a.chapter:02d}.json"
    book = json.loads(src.read_text(encoding="utf-8"))
    pages = book["pages"]
    picks = []
    for no in a.sections:
        idx = next((i for i, p in enumerate(pages) if p["title"].split()[0] == no), None)
        if idx is None:
            raise SystemExit(f"절 {no}이 {src.name}에 없습니다")
        picks.append((idx, pages[idx]))

    course_path = PKG / "course.json"
    course = json.loads(course_path.read_text(encoding="utf-8"))
    lesson = json.loads((PKG / "lessons" / a.lesson / "lesson.json").read_text(encoding="utf-8"))
    span = list(range(lesson["source_pages"][0], lesson["source_pages"][1] + 1))

    blocks = []
    for n, (idx, page) in enumerate(picks):
        if n:
            blocks.append({"type": "h", "text": page["title"]})
        for b in page.get("blocks", []):
            b = dict(b)
            if b["type"] == "image":
                img = a.book / b["path"]
                raw = img.read_bytes()
                if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
                    from PIL import Image          # JPG만 PNG로 바꿀 때 필요
                    buf = io.BytesIO()
                    Image.open(io.BytesIO(raw)).convert("RGB").save(buf, "PNG", optimize=True)
                    raw = buf.getvalue()
                sha = hashlib.sha256(raw).hexdigest()
                name = f"{sha}.png"
                (PKG / "assets" / name).write_bytes(raw)
                course["assets"][name] = {"sha256": sha, "bytes": len(raw), "source_pages": span}
                b["asset"] = name
            elif b["type"] == "box" and "title" not in b:
                b["title"] = BOX_TITLE.get(b.get("kind", ""), "")
            blocks.append(b)

    first_idx, first = picks[0]
    source = {"file": src.name, "section_index": first_idx, "revision": "REV05", "mapping_status": "reviewed",
              "sections": a.sections}
    title = first["title"] if len(picks) == 1 else f"{first['title']} 외"
    write(PKG / "lessons" / a.lesson / "explanation.json",
          {"title": title, "kind": "body", "blocks": blocks, "break": False, "level": "section", "source": source})
    write(course_path, course)

    sm_path = PKG / "source-map.json"
    sm = json.loads(sm_path.read_text(encoding="utf-8"))
    for les in sm["lessons"]:
        if les["lesson_id"] == a.lesson:
            les["explanation"] = {k: source[k] for k in ("file", "section_index", "revision", "mapping_status")}
    write(sm_path, sm)
    print(f"{a.lesson}: {', '.join(a.sections)} → 블록 {len(blocks)}개, 그림 {sum(b['type'] == 'image' for b in blocks)}개")


if __name__ == "__main__":
    main()
