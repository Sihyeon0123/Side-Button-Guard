// 자동 업데이트의 update.txt 읽기 — 윈도우와 상관없어서 리눅스에서도 시험해요 (tests/test_manifest.c)
//
// 모양 (줄 끝은 \n 만, 순서·글자 그대로여야 해요):
//   sbg-update 1
//   version 1.2.3
//   sha256 <exe 의 SHA-256, 소문자 16진수 64자>
//   sig <앞의 세 줄(줄 끝 포함)의 SHA-256 에 대한 ECDSA P-256 서명 r‖s, 소문자 16진수 128자>
//
// 서명이 버전까지 덮어서, 예전 버전의 update.txt 를 다시 내밀어도 더 높은 버전인 척할 수 없어요.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    char version[16];      // "1.2.3"
    uint64_t ver;          // 파일 버전과 같은 모양 (major<<48 | minor<<32 | patch<<16)
    uint8_t sha256[32];    // exe 의 SHA-256
    uint8_t sig[64];       // r‖s
    size_t signed_len;     // 서명한 부분 (앞의 세 줄) 길이
} sbg_manifest;

static inline int sbg_hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1; // 대문자·다른 글자는 받지 않아요 (모양을 하나로)
}

// 16진수 n*2 글자 → n 바이트. 정확히 그 길이여야 해요
static inline int sbg_unhex(const char *s, size_t slen, uint8_t *out, size_t n) {
    if (slen != n * 2) return 0;
    for (size_t i = 0; i < n; i++) {
        int a = sbg_hexval(s[2 * i]), b = sbg_hexval(s[2 * i + 1]);
        if (a < 0 || b < 0) return 0;
        out[i] = (uint8_t)(a << 4 | b);
    }
    return 1;
}

// "1.2.3" → 버전 값. 숫자 세 개(각 0~65535)와 점 두 개만 받아요
static inline int sbg_parse_version(const char *s, size_t len, uint64_t *out) {
    uint64_t part[3] = {0, 0, 0};
    int k = 0, digits = 0;
    if (len == 0 || len > 15) return 0;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (c >= '0' && c <= '9') {
            part[k] = part[k] * 10 + (uint64_t)(c - '0');
            if (part[k] > 65535 || ++digits > 5) return 0;
        } else if (c == '.' && digits > 0 && k < 2) {
            k++;
            digits = 0;
        } else {
            return 0;
        }
    }
    if (k != 2 || digits == 0) return 0;
    *out = part[0] << 48 | part[1] << 32 | part[2] << 16;
    return 1;
}

// 한 줄 읽기: "<이름> <값>\n" 에서 값을 돌려줘요
static inline int sbg_line(const char *buf, size_t len, size_t *pos, const char *key, const char **val, size_t *vlen) {
    size_t kl = strlen(key), p = *pos;
    if (len - p < kl + 1 || memcmp(buf + p, key, kl) != 0 || buf[p + kl] != ' ') return 0;
    p += kl + 1;
    size_t start = p;
    while (p < len && buf[p] != '\n') {
        if ((unsigned char)buf[p] < 0x20 || (unsigned char)buf[p] > 0x7e) return 0;
        p++;
    }
    if (p >= len) return 0; // 줄 끝(\n)이 꼭 있어야 해요
    *val = buf + start;
    *vlen = p - start;
    *pos = p + 1;
    return 1;
}

// 성공하면 1. 모양이 하나라도 다르면 0
static inline int sbg_parse_manifest(const char *buf, size_t len, sbg_manifest *m) {
    static const char head[] = "sbg-update 1\n";
    const char *v;
    size_t vl, pos = sizeof head - 1;
    memset(m, 0, sizeof *m);
    if (len > 4096 || len < pos || memcmp(buf, head, pos) != 0) return 0;
    if (!sbg_line(buf, len, &pos, "version", &v, &vl) || !sbg_parse_version(v, vl, &m->ver)) return 0;
    memcpy(m->version, v, vl);
    m->version[vl] = 0;
    if (!sbg_line(buf, len, &pos, "sha256", &v, &vl) || !sbg_unhex(v, vl, m->sha256, 32)) return 0;
    m->signed_len = pos;
    if (!sbg_line(buf, len, &pos, "sig", &v, &vl) || !sbg_unhex(v, vl, m->sig, 64)) return 0;
    return pos == len; // 뒤에 다른 것이 붙어 있으면 안 돼요
}

// ---------- Aurora 앱 보관함의 공개 업데이트 응답(JSON)에서 글자 값 하나 꺼내기 ----------
// 맨 바깥 객체의 key 만 봐요 (notes 같은 글자 안에 "manifest" 가 들어 있어도 속지 않게).
// 꺼낸 값은 ASCII 만 받아요 (\u 로 온 한글 등은 거절). 성공하면 길이, 없거나 모양이 틀리면 -1.

// j[*i] 의 " 부터 글자 하나를 읽고 *i 를 닫는 " 다음으로 옮겨요. out 이 NULL 이면 건너뛰기만
static inline int sbg_json_unstr(const char *j, size_t n, size_t *i, char *out, size_t cap) {
    size_t p = *i + 1, o = 0;
    while (p < n && j[p] != '"') {
        unsigned c = (unsigned char)j[p++];
        if (c < 0x20) return -1;
        if (c == '\\') {
            if (p >= n) return -1;
            char e = j[p++];
            switch (e) {
            case '"': c = '"'; break;
            case '\\': c = '\\'; break;
            case '/': c = '/'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            case 't': c = '\t'; break;
            case 'u': {
                if (n - p < 4) return -1;
                c = 0;
                for (int k = 0; k < 4; k++) {
                    char h = j[p++];
                    c <<= 4;
                    if (h >= '0' && h <= '9') c |= (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f') c |= (unsigned)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') c |= (unsigned)(h - 'A' + 10);
                    else return -1;
                }
                if (c >= 0x80 && out) return -1;
                break;
            }
            default: return -1;
            }
        } else if (c >= 0x80 && out) {
            return -1;
        }
        if (out) {
            if (o + 1 >= cap) return -1;
            out[o++] = (char)c;
        }
    }
    if (p >= n) return -1;
    if (out) out[o] = 0;
    *i = p + 1;
    return (int)o;
}

static inline int sbg_json_str(const char *j, size_t n, const char *key, char *out, size_t cap) {
    int depth = 0;
    size_t i = 0;
    while (i < n) {
        char c = j[i];
        if (c == '"') {
            size_t s = i;
            if (sbg_json_unstr(j, n, &i, NULL, 0) < 0) return -1;
            size_t q = i;
            while (q < n && (j[q] == ' ' || j[q] == '\t' || j[q] == '\r' || j[q] == '\n')) q++;
            if (depth == 1 && q < n && j[q] == ':') { // 맨 바깥의 key
                char k[32];
                size_t t = s;
                int kl = sbg_json_unstr(j, n, &t, k, sizeof k);
                q++;
                while (q < n && (j[q] == ' ' || j[q] == '\t' || j[q] == '\r' || j[q] == '\n')) q++;
                if (kl >= 0 && strcmp(k, key) == 0) {
                    if (q >= n || j[q] != '"') return -1; // 글자가 아니에요
                    return sbg_json_unstr(j, n, &q, out, cap);
                }
            }
            continue;
        }
        if (c == '{' || c == '[') depth++;
        if (c == '}' || c == ']') depth--;
        if (depth < 0) return -1;
        i++;
    }
    return -1;
}
