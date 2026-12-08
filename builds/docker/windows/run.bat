@echo off
rem tls-master-ci: OpenSSL 3 headers for the TLS code (build-x86 = 32-bit headers)
set CI_OSSL=win64
if /i "%~n1" == "build-x86" set CI_OSSL=win32
docker run --rm -e OPENSSL_DIR=C:\firebird-build\ci-openssl\%CI_OSSL% -v %cd%\..\..\..:C:\firebird firebirdsql/firebird-builder-windows:fb6-x86-x64-windows-v1 %1
