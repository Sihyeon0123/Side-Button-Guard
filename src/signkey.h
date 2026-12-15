// 자동 업데이트의 서명을 확인하는 공개 키예요 (ECDSA P-256, X‖Y 를 소문자 16진수 128자로).
// 짝이 되는 개인 키는 GitHub 저장소 시크릿 SBG_SIGN_KEY 에만 있어요 (scripts/make-sign-key.ps1 로 만들어요).
// 공개 키는 숨길 필요가 없어요. 비어 있으면 자동 업데이트를 하지 않아요.
#pragma once
#define SBG_SIGN_PUB "87b8b42c2e191835e4340b740ba4cdb5329a206c96e8c3ffcdb164e163a4a78f386f1e2d54f2656b751c22695098bbe341a8be7916b5136068740d812635b1f0"
