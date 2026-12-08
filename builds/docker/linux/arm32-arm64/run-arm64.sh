#!/bin/sh
mkdir -p `pwd`/../../../../gen
docker run --platform arm64 --rm \
	-e CTNG_UID=${CTNG_UID:-$(id -u)} \
	-e CTNG_GID=${CTNG_GID:-$(id -g)} \
	-e CPPFLAGS=-I/firebird/ci-openssl/arm64/include \
	-e CXXFLAGS=-I/firebird/ci-openssl/arm64/include \
	-v `pwd`/../../../..:/firebird:ro \
	-v `pwd`/../../../../gen:/home/ctng/firebird-build/gen \
	-t firebirdsql/firebird-builder-linux:fb6-arm64-ng-v2
