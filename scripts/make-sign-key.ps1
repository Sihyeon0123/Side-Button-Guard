# 자동 업데이트 서명 키를 만들어요 (ECDSA P-256). 윈도우 PowerShell 5.1 에서 돌아요.
#
#   powershell -ExecutionPolicy Bypass -File scripts\make-sign-key.ps1
#
# - 개인 키(비밀 값 d, base64)는 화면에 보이지 않고 클립보드에만 들어가요.
#   GitHub 저장소 Settings → Secrets and variables → Actions → New repository secret 에
#   이름 SBG_SIGN_KEY 로 붙여 넣어요. Enter 를 누르면 클립보드를 비워요.
# - 공개 키(128자)는 화면에 보여 줘요. 공개돼도 괜찮아요 — src/signkey.h 의 SBG_SIGN_PUB 에 넣어요.
# - 키는 파일로 남기지 않아요. 잃어버리면 새로 만들고 공개 키를 바꾼 버전을 한 번 손으로 설치하면 돼요.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Core
Add-Type -AssemblyName System.Windows.Forms

$p = New-Object System.Security.Cryptography.CngKeyCreationParameters
$p.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
$p.KeyCreationOptions = [System.Security.Cryptography.CngKeyCreationOptions]::None
$k = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::ECDsaP256, $null, $p)
try {
  # BCRYPT_ECCKEY_BLOB: 매직(4) 길이(4) X(32) Y(32) d(32)
  $b = $k.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)
  if ($b.Length -ne 104 -or [BitConverter]::ToInt32($b, 4) -ne 32) { throw '키 모양이 예상과 달라요' }
  $pub = -join ($b[8..71] | ForEach-Object { $_.ToString('x2') })
  [System.Windows.Forms.Clipboard]::SetText([Convert]::ToBase64String($b, 72, 32))
  [Array]::Clear($b, 0, $b.Length)
} finally {
  $k.Dispose()
}

Write-Host ''
Write-Host '개인 키를 클립보드에 넣었어요 (화면에는 보여 주지 않아요).'
Write-Host 'GitHub 저장소 → Settings → Secrets and variables → Actions → New repository secret'
Write-Host '  이름: SBG_SIGN_KEY   값: 붙여 넣기 (Ctrl+V)'
Write-Host ''
Write-Host '공개 키 (src/signkey.h 의 SBG_SIGN_PUB 에 넣어요, 알려 줘도 괜찮아요):'
Write-Host $pub
Write-Host ''
Read-Host '시크릿에 붙여 넣었으면 Enter 를 눌러 주세요. 클립보드를 비울게요'
[System.Windows.Forms.Clipboard]::Clear()
Write-Host '클립보드를 비웠어요. Win+V 클립보드 기록을 켜 두었다면 거기서도 지워 주세요.'
