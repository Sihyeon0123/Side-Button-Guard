// 버튼 떨림(채터링) 막기 — 윈도우와 상관없는 순수한 계산이라 리눅스에서도 시험해요 (tests/test_debounce.c)
//
// 규칙
//   1. 받아들인 누름에서 ms 안에 다시 들어온 누름은 버려요 (G Hub 매크로의 "한 번 누르면 200ms 동안 무시"와 같아요)
//   2. 뗀 뒤 짧은 시간(release_ms) 안에 다시 들어온 누름도 버려요 (오래 누르고 뗄 때 생기는 떨림)
//   3. 버린 누름의 짝인 뗌도 함께 버려요 (프로그램이 "뗌"만 받는 일이 없게)
//      단, 프로그램이 아직 눌린 것으로 알고 있으면 뗌은 꼭 보내요 (버튼이 눌린 채로 남지 않게)
//   ms 가 0 이면 그 버튼은 막지 않아요
#ifndef SBG_DEBOUNCE_H
#define SBG_DEBOUNCE_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint32_t last_down; // 마지막으로 받아들인 누름 (ms, 컴퓨터를 켠 뒤 시간)
    uint32_t last_up;   // 마지막으로 받아들인 뗌
    bool has_down;
    bool has_up;
    bool eat_up;   // 버린 누름의 뗌을 기다리는 중
    bool app_down; // 받아들인 누름의 뗌을 아직 보내지 않았어요 (프로그램은 눌린 것으로 알아요)
} sbg_btn;

// 뗀 뒤 떨림을 보는 시간: 스위치 떨림은 보통 수십 ms 라서 60ms 까지만 (일부러 빠르게 다시 누르는 건 막지 않게)
static inline uint32_t sbg_release_ms(uint32_t ms) { return ms < 60 ? ms : 60; }

// 누름이 들어왔어요. true 면 버려요
static inline bool sbg_down(sbg_btn *b, uint32_t now, uint32_t ms) {
    if (ms == 0) {
        b->eat_up = false;
        b->last_down = now;
        b->has_down = true;
        b->app_down = true;
        return false;
    }
    // 빼기는 부호 없는 수로 해서 49일마다 시간이 0 으로 돌아가도 맞아요
    bool near_down = b->has_down && (uint32_t)(now - b->last_down) < ms;
    bool near_up = b->has_up && (uint32_t)(now - b->last_up) < sbg_release_ms(ms);
    if (near_down || near_up) {
        b->eat_up = true;
        return true;
    }
    b->last_down = now;
    b->has_down = true;
    b->eat_up = false;
    b->app_down = true;
    return false;
}

// 뗌이 들어왔어요. true 면 버려요
static inline bool sbg_up(sbg_btn *b, uint32_t now) {
    if (!b->app_down && b->eat_up) {
        b->eat_up = false;
        return true;
    }
    b->app_down = false;
    b->last_up = now;
    b->has_up = true;
    return false;
}

#endif
