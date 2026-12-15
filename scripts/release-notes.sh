#!/usr/bin/env bash
# 릴리스 설명을 만들어요: 이전 v* 태그 다음부터 이 커밋까지의 커밋 설명을 모아요.
#   scripts/release-notes.sh <커밋>          릴리스용 (제목 + 본문)
#   scripts/release-notes.sh <커밋> --short  앱 보관함용 (제목만, 한 줄씩)
# Co-Authored-By·Claude-Session 같은 꼬리 줄은 빼요. 합치기 커밋도 빼요.
set -euo pipefail
sha=${1:?커밋을 적어 주세요}
prev=$(git describe --tags --abbrev=0 --match 'v[0-9]*' "$sha^" 2>/dev/null || true)
range=${prev:+$prev..}$sha
strip() { grep -Ev '^(Co-Authored-By|Claude-Session|Signed-off-by):' || true; }
if [ "${2:-}" = --short ]; then
  git log --no-merges --reverse --format='- %s' "$range"
  exit 0
fi
echo "Side-Button-Guard.exe 를 받아서 실행하세요. 이미 설치돼 있으면 실행만 하면 설정은 그대로 두고 업데이트해요. 자세한 사용법은 README 를 봐 주세요."
echo
echo "## 바뀐 점${prev:+ ($prev 다음부터)}"
git log --no-merges --reverse --format='%x1e%s%n%b' "$range" | strip | awk '
  BEGIN { RS = "\x1e" }
  NF { n = split($0, l, "\n"); print ""; print "### " l[1]; for (i = 2; i <= n; i++) if (l[i] != "") print l[i] }'
