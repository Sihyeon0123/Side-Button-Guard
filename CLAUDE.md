# Side Button Guard

마우스 사이드 버튼 더블클릭(스위치 떨림)을 막는 윈도우 프로그램. C + Win32, mingw-w64 로 리눅스에서 빌드해요.

## 빌드·검사 (고치면 반드시)

```bash
./build.sh test   # 떨림 막기 규칙 시험 (src/debounce.h)
./build.sh        # build/Side-Button-Guard.exe (-Werror)
```

- 이 저장소 작업 환경에는 윈도우가 없어요. 진짜 윈도우 시험은 GitHub Actions 의 `windows-smoke` 가 해요 (켜기·끄기·작업 스케줄러 등록·지우기·잘못된 SID 거절). 푸시한 뒤 결과를 확인해요.
- 막는 규칙을 바꾸면 `tests/test_debounce.c` 에 경우를 더해요. 버튼이 눌린 채로 남는 경우(뗌을 버림)가 없어야 해요.

## 규칙

- 화면 문구·주석·README·커밋 메시지는 해요체 ("저장했어요", "다시 해 주세요").
- 화면 글자는 `main.c` 에서 넣어요 (`app.rc` 에는 한글을 넣지 않아요 — windres 인코딩 문제).
- 훅 콜백(`mouse_proc`, 설정 창 램프의 `lamp_proc`)은 빨리 끝나야 해요. 파일·레지스트리·잠금을 쓰지 않아요 (오래 걸리면 윈도우가 훅을 몰래 떼어 버려요).
- 보안: 관리자 권한으로 켜지는 exe 는 Program Files 에만. 관리자 단계 인자는 SID 형식만 받고 경로는 받지 않아요. 외부 프로그램은 시스템 폴더의 전체 경로로 불러요. 인터넷 접속 없음.
- 버전을 올리면 `main.c` 의 `APP_VERSION` 과 `app.rc` 의 버전을 함께, 릴리스는 `v1.2.3` 태그로.
