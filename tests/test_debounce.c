// 떨림 막기 규칙 시험: gcc -std=c11 -Wall -Wextra -o build/test tests/test_debounce.c && build/test
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/debounce.h"

static int fails = 0;

// 입력을 차례로 넣고 지나간 것만 글자로 모아요. "D10" = 10ms 에 누름, "U50" = 50ms 에 뗌
static void run(const char *name, uint32_t ms, const char *events, const char *want) {
    sbg_btn b = {0};
    char got[256] = "";
    char buf[256];
    strncpy(buf, events, sizeof buf - 1);
    buf[sizeof buf - 1] = 0;
    for (char *t = strtok(buf, " "); t; t = strtok(NULL, " ")) {
        uint32_t at = (uint32_t)strtoul(t + 1, NULL, 10);
        bool drop = t[0] == 'D' ? sbg_down(&b, at, ms) : sbg_up(&b, at);
        if (!drop) {
            if (got[0]) strcat(got, " ");
            strcat(got, t);
        }
    }
    if (strcmp(got, want) != 0) {
        printf("실패 %s\n  넣은 것: %s\n  기대: %s\n  나온 것: %s\n", name, events, want, got);
        fails++;
    } else {
        printf("통과 %s\n", name);
    }
}

int main(void) {
    run("한 번 누르기는 그대로", 200, "D0 U80", "D0 U80");
    run("누르는 순간 떨림 (누름-뗌-누름-뗌)", 200, "D0 U4 D9 U90", "D0 U4");
    run("누름이 두 번 들어와도 뗌은 꼭 보내요 (눌린 채로 남지 않게)", 200, "D0 D6 U90", "D0 U90");
    run("누름 두 번 뒤 뗌이 두 번", 200, "D0 D6 U90 U95", "D0 U90");
    run("짝 없는 뗌은 그대로 보내요", 200, "U5 D300 U380", "U5 D300 U380");
    run("200ms 안의 두 번째 누름은 짝인 뗌까지 버려요", 200, "D0 U60 D150 U210", "D0 U60");
    run("200ms 가 지난 누름은 받아요", 200, "D0 U60 D260 U320", "D0 U60 D260 U320");
    run("오래 누르고 뗄 때 떨림", 200, "D0 U1000 D1012 U1020", "D0 U1000");
    run("뗀 뒤 60ms 가 지나면 받아요", 200, "D0 U1000 D1070 U1150", "D0 U1000 D1070 U1150");
    run("0ms 는 막지 않아요", 0, "D0 U4 D9 U90", "D0 U4 D9 U90");
    run("짧게 정하면 뗀 뒤 시간도 짧아져요 (30ms)", 30, "D0 U10 D35 U50 D45 U60", "D0 U10 D45 U60");
    // 왼쪽·오른쪽 클릭 (짧은 시간)
    run("클릭: 누르는 순간 떨림은 막아요 (40ms)", 40, "D0 U3 D8 U70", "D0 U3");
    run("클릭: 빠른 더블클릭(110ms)은 그대로", 40, "D0 U50 D110 U160", "D0 U50 D110 U160");
    run("클릭: 아주 빠른 연타(60ms 간격)도 그대로 (30ms)", 30, "D0 U25 D60 U85 D120 U145", "D0 U25 D60 U85 D120 U145");
    run("클릭: 끌다가 놓을 때 떨림", 40, "D0 U900 D905 U912", "D0 U900");
    run("클릭: 누름이 떨려도 뗌은 꼭 보내요 (끌기가 남지 않게)", 40, "D0 D5 U500", "D0 U500");
    run("시간이 0 으로 돌아가도 (49일)", 200, "D4294967200 U4294967250 D50 U100", "D4294967200 U4294967250");
    run("시간이 0 으로 돌아간 뒤 충분히 지나면", 200, "D4294967200 U4294967250 D300 U380", "D4294967200 U4294967250 D300 U380");
    if (fails) {
        printf("%d개 실패\n", fails);
        return 1;
    }
    printf("모두 통과\n");
    return 0;
}
