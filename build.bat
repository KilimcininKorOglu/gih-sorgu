@echo off
setlocal enabledelayedexpansion
:: Use UTF-8 code page so Turkish output renders correctly
chcp 65001 >nul

echo ========================================
echo   GiH Sorgu - Derleme Betiği
echo ========================================
echo.

set BINARY_NAME=gih-sorgu

:: Get version info
for /f "tokens=*" %%i in ('git describe --tags --abbrev^=0 2^>nul') do set RAW_VERSION=%%i
if not defined RAW_VERSION (
    set VERSION=dev
) else (
    set VERSION=!RAW_VERSION:v=!
)

for /f "tokens=*" %%i in ('git rev-parse --short HEAD 2^>nul') do set COMMIT=%%i
if not defined COMMIT set COMMIT=local

:: Windows PowerShell 5.1 has no Get-Date -AsUTC
for /f "tokens=*" %%i in ('powershell -NoProfile -command "[DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')"') do set BUILD_TIME=%%i
if not defined BUILD_TIME set BUILD_TIME=unknown

echo Sürüm: %VERSION%
echo Commit: %COMMIT%
echo Derleme Zamanı: %BUILD_TIME%
echo.

set LDFLAGS=-s -w -X main.Version=%VERSION% -X main.BuildCommit=%COMMIT% -X main.BuildTime=%BUILD_TIME%

:: Every target ends with "exit /b", which keeps the exit code of its last
:: command. So a target works from the command line and with "call".
if "%~1"=="" goto build-all
goto %~1

:build
    go build -ldflags "%LDFLAGS%" -o %BINARY_NAME%.exe .
    exit /b %errorlevel%

:build-all
    if not exist dist mkdir dist
    echo Tüm platformlar için derleniyor...
    echo.

    echo [1/6] Windows AMD64...
    call :cross windows amd64 .exe || goto build-failed

    echo [2/6] Windows ARM64...
    call :cross windows arm64 .exe || goto build-failed

    echo [3/6] Linux AMD64...
    call :cross linux amd64 || goto build-failed

    echo [4/6] Linux ARM64...
    call :cross linux arm64 || goto build-failed

    echo [5/6] macOS AMD64 (Intel)...
    call :cross darwin amd64 || goto build-failed

    echo [6/6] macOS ARM64 (Apple Silicon)...
    call :cross darwin arm64 || goto build-failed

    echo.
    echo ========================================
    echo   Derleme tamamlandı!
    echo ========================================
    echo.
    echo Çıktı dosyaları:
    dir /b dist\
    exit /b 0

:: Builds one platform: GOOS, GOARCH, file extension
:cross
    set GOOS=%1
    set GOARCH=%2
    go build -ldflags "%LDFLAGS%" -o dist\%BINARY_NAME%-%1-%2%3 .
    exit /b %errorlevel%

:build-failed
    echo.
    echo Derleme başarısız oldu. 1>&2
    exit /b 1

:clean
    if exist %BINARY_NAME%.exe del %BINARY_NAME%.exe
    if exist dist rmdir /s /q dist
    go clean
    exit /b %errorlevel%

:test
    go test ./...
    exit /b %errorlevel%

:test-race
    go test -race ./...
    exit /b %errorlevel%

:test-cover
    go test -cover ./...
    exit /b %errorlevel%

:test-verbose
    go test -v ./...
    exit /b %errorlevel%

:bench
    go test -bench=. -benchmem ./...
    exit /b %errorlevel%

:fmt
    go fmt ./...
    exit /b %errorlevel%

:vet
    go vet ./...
    exit /b %errorlevel%

:: Fails when a function has a cyclomatic complexity above 10
:cyclo
    go run github.com/fzipp/gocyclo/cmd/gocyclo@v0.6.0 -over 10 .
    exit /b %errorlevel%

:lint
    call :fmt || exit /b 1
    call :vet || exit /b 1
    call :cyclo || exit /b 1
    exit /b 0

:run
    call :build || exit /b 1
    %BINARY_NAME%.exe
    exit /b %errorlevel%

:help
    echo Kullanılabilir komutlar:
    echo   build       - Geçerli platform için ikili dosya derle
    echo   build-all   - Tüm platformlar için çapraz derle (dist\)
    echo   clean       - Derleme çıktılarını temizle
    echo   test        - Tüm testleri çalıştır
    echo   test-race   - Testleri race dedektörü ile çalıştır
    echo   test-cover  - Testleri kapsam ölçümüyle çalıştır
    echo   test-verbose - Testleri ayrıntılı çalıştır
    echo   bench       - Benchmark'ları çalıştır
    echo   fmt         - Kodu biçimlendir
    echo   vet         - go vet çalıştır
    echo   cyclo       - Fonksiyon karmaşıklığını denetle (en fazla 10)
    echo   lint        - fmt, vet ve cyclo çalıştır
    echo   run         - Derle ve çalıştır
    exit /b 0
