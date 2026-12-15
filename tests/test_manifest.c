// update.txt 읽기 시험 (src/manifest.h). 모양이 조금만 달라도 거절해야 해요
#include <stdio.h>
#include <string.h>

#include "../src/manifest.h"

static int fails = 0;
#define CHECK(cond, name)                         \
    do {                                          \
        if (cond)                                 \
            printf("  통과  %s\n", name);         \
        else {                                    \
            printf("  실패  %s\n", name);         \
            fails++;                              \
        }                                         \
    } while (0)

#define SHA "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
#define SIG SHA SHA

static int ok(const char *s) {
    sbg_manifest m;
    return sbg_parse_manifest(s, strlen(s), &m);
}

int main(void) {
    sbg_manifest m;
    const char *good = "sbg-update 1\nversion 1.2.3\nsha256 " SHA "\nsig " SIG "\n";
    CHECK(sbg_parse_manifest(good, strlen(good), &m), "바른 모양");
    CHECK(strcmp(m.version, "1.2.3") == 0 && m.ver == ((uint64_t)1 << 48 | (uint64_t)2 << 32 | (uint64_t)3 << 16), "버전 값");
    CHECK(m.sha256[0] == 0x00 && m.sha256[1] == 0x11 && m.sha256[31] == 0xff && m.sig[63] == 0xff, "16진수 읽기");
    CHECK(m.signed_len == strlen("sbg-update 1\nversion 1.2.3\nsha256 " SHA "\n"), "서명한 부분은 앞의 세 줄");

    CHECK(!ok("sbg-update 2\nversion 1.2.3\nsha256 " SHA "\nsig " SIG "\n"), "다른 형식 번호");
    CHECK(!ok("sbg-update 1\r\nversion 1.2.3\r\nsha256 " SHA "\r\nsig " SIG "\r\n"), "CRLF");
    CHECK(!ok("sbg-update 1\nversion 1.2\nsha256 " SHA "\nsig " SIG "\n"), "숫자 두 개");
    CHECK(!ok("sbg-update 1\nversion 1.2.3.4\nsha256 " SHA "\nsig " SIG "\n"), "숫자 네 개");
    CHECK(!ok("sbg-update 1\nversion 1..3\nsha256 " SHA "\nsig " SIG "\n"), "빈 숫자");
    CHECK(!ok("sbg-update 1\nversion 1.2.65536\nsha256 " SHA "\nsig " SIG "\n"), "너무 큰 숫자");
    CHECK(!ok("sbg-update 1\nversion v1.2.3\nsha256 " SHA "\nsig " SIG "\n"), "v 가 붙은 버전");
    CHECK(!ok("sbg-update 1\nversion 1.2.3\nsha256 " SHA "0\nsig " SIG "\n"), "sha256 길이");
    CHECK(!ok("sbg-update 1\nversion 1.2.3\nsha256 00112233445566778899AABBCCDDEEFF00112233445566778899aabbccddeeff\nsig " SIG "\n"), "대문자 16진수");
    CHECK(!ok("sbg-update 1\nversion 1.2.3\nsha256 " SHA "\nsig " SHA "\n"), "sig 길이");
    CHECK(!ok("sbg-update 1\nversion 1.2.3\nsha256 " SHA "\nsig " SIG), "마지막 줄 끝 없음");
    CHECK(!ok("sbg-update 1\nversion 1.2.3\nsha256 " SHA "\nsig " SIG "\nextra 1\n"), "뒤에 붙은 줄");
    CHECK(!ok("sbg-update 1\nsha256 " SHA "\nversion 1.2.3\nsig " SIG "\n"), "줄 순서");
    CHECK(!ok(""), "빈 파일");

    printf(fails ? "실패 %d개\n" : "모두 통과\n", fails);
    return fails ? 1 : 0;
}
