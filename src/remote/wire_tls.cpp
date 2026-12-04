/*
 *	PROGRAM:	Remote interface
 *	MODULE:		wire_tls.cpp
 *	DESCRIPTION:	Native TLS under the wire protocol -- see wire_tls.h
 *
 *  The contents of this file are subject to the Initial
 *  Developer's Public License Version 1.0 (the "License");
 *  you may not use this file except in compliance with the
 *  License. You may obtain a copy of the License at
 *  https://www.firebirdsql.org/en/initial-developer-s-public-license-version-1-0/
 *
 *  Software distributed under the License is distributed AS IS,
 *  WITHOUT WARRANTY OF ANY KIND, either express or implied.
 *  See the License for the specific language governing rights
 *  and limitations under the License.
 */

#include "firebird.h"
#include "../remote/wire_tls.h"
#include "../common/config/config.h"
#include "../common/classes/locks.h"
#include "../common/classes/GenericMap.h"

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include "../common/utils_proto.h"

#include <errno.h>
#include <string.h>
#include <sys/stat.h>
#ifndef WIN_NT
#include <unistd.h>
#else
#include <io.h>
#define access _access
#define R_OK 4
#endif

#ifdef WIN_NT
#include <ws2tcpip.h>
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <poll.h>
#include <fcntl.h>
#endif

using namespace Firebird;

namespace WireTls {

struct Session
{
	SSL* ssl;
	SOCKET sock;
	Mutex lock;			// one OpenSSL call at a time on this connection
	bool closed;
};

namespace {

const unsigned char TLS_HANDSHAKE_RECORD = 0x16;

// One SSL_CTX per (role, certificate, key, CA, client certificate rule, CRL) -- built once, shared by every
// connection with those settings; rebuilt when one of the files changes (a renewed certificate, a new CRL), so a
// revocation takes effect for the next connection without a restart. A replaced context is freed by OpenSSL when its
// last connection ends (SSL_new holds a reference).
Mutex* ctxMutex = nullptr;
GenericMap<Pair<Left<string, SSL_CTX*> > >* ctxCache = nullptr;
GenericMap<Pair<Left<string, string> > >* ctxStamp = nullptr;	// id -> the files' modification times when built

// Firebird's OWN OpenSSL library context, from <install>/ssl/firebird-openssl.cnf (the FIPS provider + default_properties
// fips=yes as shipped) -- every SSL_CTX is made in it. The server AND the client are then held to the FIPS module on
// every platform without OPENSSL_CONF: a Windows program that loads fbclient.dll has no system FIPS mode and rarely that
// variable. The host program's own OpenSSL use (its default context) is not touched. No file = the default context, as
// before (on RHEL the platform's FIPS mode applies). A file that does not load fails CLOSED: no TLS context, no
// connection -- never a silent fall back to non-FIPS cryptography.
OSSL_LIB_CTX* libCtx = nullptr;
string libCtxErr;

#ifndef WIN_NT
// The socket under a TLS session, for OpenSSL: like its own socket BIO, but writes never raise SIGPIPE (MSG_NOSIGNAL,
// as the plain wire protocol sends). A peer that has closed then gives the writer EPIPE -- an error it reports -- not
// a signal that ends the process (isql, gbak and other tools have no SIGPIPE handler).
int sockWrite(BIO* b, const char* data, size_t len, size_t* written)
{
	BIO_clear_retry_flags(b);
#ifdef MSG_NOSIGNAL
	const ssize_t n = ::send(BIO_get_fd(b, nullptr), data, len, MSG_NOSIGNAL);
#else
	const ssize_t n = ::send(BIO_get_fd(b, nullptr), data, len, 0);
#endif
	if (n < 0)
	{
		if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
			BIO_set_retry_write(b);
		*written = 0;
		return 0;
	}
	*written = (size_t) n;
	return 1;
}

int sockRead(BIO* b, char* data, size_t len, size_t* readBytes)
{
	BIO_clear_retry_flags(b);
	const ssize_t n = ::recv(BIO_get_fd(b, nullptr), data, len, 0);
	if (n < 0)
	{
		if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
			BIO_set_retry_read(b);
		*readBytes = 0;
		return 0;
	}
	if (n == 0)
		BIO_set_flags(b, BIO_FLAGS_IN_EOF);
	*readBytes = (size_t) n;
	return n > 0 ? 1 : 0;
}

long sockCtrl(BIO* b, int cmd, long num, void* ptr)
{
	switch (cmd)
	{
	case BIO_C_SET_FD:
		BIO_set_data(b, (void*) (intptr_t) *(int*) ptr);
		BIO_set_shutdown(b, (int) num);
		BIO_set_init(b, 1);
		return 1;
	case BIO_C_GET_FD:
		if (!BIO_get_init(b))
			return -1;
		if (ptr)
			*(int*) ptr = (int) (intptr_t) BIO_get_data(b);
		return (long) (intptr_t) BIO_get_data(b);
	case BIO_CTRL_GET_CLOSE:
		return BIO_get_shutdown(b);
	case BIO_CTRL_SET_CLOSE:
		BIO_set_shutdown(b, (int) num);
		return 1;
	case BIO_CTRL_EOF:
		return BIO_test_flags(b, BIO_FLAGS_IN_EOF) ? 1 : 0;
	case BIO_CTRL_DUP:
	case BIO_CTRL_FLUSH:
		return 1;
	default:
		return 0;
	}
}

int sockDestroy(BIO* b)
{
	// the socket belongs to the port (closed by inet.cpp), never to the BIO
	BIO_set_init(b, 0);
	BIO_set_data(b, nullptr);
	return 1;
}

BIO_METHOD* sockMethod = nullptr;	// built once in initOnce

// SSL_set_fd with the BIO above; false = no memory
bool bindSocket(SSL* ssl, SOCKET s)
{
	BIO* bio = BIO_new(sockMethod);
	if (!bio)
		return false;
	int fd = (int) s;
	BIO_ctrl(bio, BIO_C_SET_FD, BIO_NOCLOSE, &fd);
	SSL_set_bio(ssl, bio, bio);		// the SSL owns the BIO now
	return true;
}
#else
bool bindSocket(SSL* ssl, SOCKET s)
{
	return SSL_set_fd(ssl, (int) s) == 1;
}
#endif

void initOnce()
{
	static bool done = false;
	static Mutex initMutex;
	MutexLockGuard guard(initMutex, FB_FUNCTION);
	if (done)
		return;
	OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, nullptr);
#ifndef WIN_NT
	sockMethod = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK | BIO_TYPE_DESCRIPTOR, "Firebird socket");
	BIO_meth_set_write_ex(sockMethod, sockWrite);
	BIO_meth_set_read_ex(sockMethod, sockRead);
	BIO_meth_set_ctrl(sockMethod, sockCtrl);
	BIO_meth_set_destroy(sockMethod, sockDestroy);
#endif
	ctxMutex = FB_NEW_POOL(*getDefaultMemoryPool()) Mutex;
	ctxCache = FB_NEW_POOL(*getDefaultMemoryPool()) GenericMap<Pair<Left<string, SSL_CTX*> > >(*getDefaultMemoryPool());
	ctxStamp = FB_NEW_POOL(*getDefaultMemoryPool()) GenericMap<Pair<Left<string, string> > >(*getDefaultMemoryPool());
	const PathName cnf = fb_utils::getPrefix(IConfigManager::DIR_CONF, "ssl/firebird-openssl.cnf");
	if (access(cnf.c_str(), 0) == 0)	// exists (mode 0 = F_OK on POSIX and MSVC); an unreadable file fails closed below
	{
		libCtx = OSSL_LIB_CTX_new();
		if (!libCtx || !OSSL_LIB_CTX_load_config(libCtx, cnf.c_str()))
		{
			libCtxErr.printf("WireTls: the OpenSSL configuration %s does not load", cnf.c_str());
			for (unsigned long e; (e = ERR_get_error()) != 0; )
			{
				char buf[256];
				ERR_error_string_n(e, buf, sizeof(buf));
				libCtxErr += "; ";
				libCtxErr += buf;
			}
			if (libCtx)
				OSSL_LIB_CTX_free(libCtx);
			libCtx = nullptr;
		}
	}
	done = true;
}

// Every queued OpenSSL error, oldest first, "; " between; clears the queue
string sslErrors(const char* what)
{
	string s(what);
	unsigned long e;
	char buf[256];
	bool first = true;
	while ((e = ERR_get_error()) != 0)
	{
		ERR_error_string_n(e, buf, sizeof(buf));
		s += first ? ": " : "; ";
		s += buf;
		first = false;
	}
	return s;
}

// the socket error the wire layer reads back (INET_ERRNO: errno; on Windows WSAGetLastError())
int fail(int e)
{
#ifdef WIN_NT
	WSASetLastError(e == EINTR ? WSAEINTR : e == ECONNRESET ? WSAECONNRESET : WSAECONNABORTED);
#endif
	errno = e;
	return -1;
}

// wait until the socket has something to read (or fails); without the session lock
bool waitReadable(SOCKET s)
{
#ifdef WIN_NT
	WSAPOLLFD pf;
	pf.fd = s;
	pf.events = POLLRDNORM;
	pf.revents = 0;
	return WSAPoll(&pf, 1, -1) > 0;
#else
	pollfd pf;
	pf.fd = s;
	pf.events = POLLIN;
	pf.revents = 0;
	int n;
	do {
		n = poll(&pf, 1, -1);
	} while (n < 0 && errno == EINTR);
	return n > 0;
#endif
}

const char* confStr(const char* v)
{
	return (v && *v) ? v : nullptr;
}

// "size.mtime" of a file ("-" when absent): a change means the context is rebuilt
void addStamp(string& stamp, const char* file)
{
	struct stat st;
	string one("-");
	if (file && stat(file, &st) == 0)
		one.printf("%lld.%lld", (long long) st.st_size, (long long) st.st_mtime);
	stamp += one;
	stamp += '|';
}

// a client certificate / key path with %u: the login in lower case put in its place (letters, digits, _ $ - . only --
// a login can never name a file outside the configured folder); false + err when there is no usable login
bool perUserPath(const char* path, const char* user, string& out, string& err)
{
	out = path;
	if (!strstr(path, "%u"))
		return true;
	string login(user ? user : "");
	login.trim();
	login.lower();
	if (login.isEmpty())
	{
		err.printf("WireTls: %s names a certificate per login (%%u), but this connection has no user name", path);
		return false;
	}
	for (FB_SIZE_T i = 0; i < login.length(); ++i)
	{
		const char c = login[i];
		if (!(isalnum((unsigned char) c) || c == '_' || c == '$' || c == '-' || c == '.') || (c == '.' && i == 0))
		{
			err.printf("WireTls: the login \"%s\" cannot name a certificate file", login.c_str());
			return false;
		}
	}
	FB_SIZE_T pos;
	while ((pos = out.find("%u")) != string::npos)
		out.replace(pos, 2, login);
	return true;
}

// true when the first certificate in the file may authenticate a TLS client (no extended key usage, or clientAuth).
// Read through a BIO, never a FILE*: on Windows a FILE* from this module's C runtime handed to the OpenSSL DLL goes
// through OPENSSL_Uplink, which needs applink.c in the APPLICATION -- fbclient.dll cannot supply it, and every program
// that loaded the client died "no OPENSSL_Applink" on its first client-certificate connection.
bool clientUsable(const char* certFile)
{
	BIO* f = BIO_new_file(certFile, "r");
	if (!f)
		return true;	// the load below names the problem
	X509* x = PEM_read_bio_X509(f, nullptr, nullptr, nullptr);
	BIO_free(f);
	if (!x)
		return true;
	const bool ok = X509_check_purpose(x, X509_PURPOSE_SSL_CLIENT, 0) == 1;
	X509_free(x);
	return ok;
}

// The shared context for this role and these files; nullptr + err when a file is missing or unusable
SSL_CTX* getContext(bool server, const Config* conf, string& err, const char* user = nullptr)
{
	const char* certConf = confStr(conf ? conf->getTlsCertificateFile() : nullptr);
	const char* keyConf = confStr(conf ? conf->getTlsKeyFile() : nullptr);
	string certPath, keyPath;
	if (!server)	// the client: one certificate per login when the path says %u
	{
		if ((certConf && !perUserPath(certConf, user, certPath, err)) || (keyConf && !perUserPath(keyConf, user, keyPath, err)))
			return nullptr;
	}
	else
	{
		certPath = certConf ? certConf : "";
		keyPath = keyConf ? keyConf : "";
	}
	const char* cert = certPath.hasData() ? certPath.c_str() : nullptr;
	const char* key = keyPath.hasData() ? keyPath.c_str() : nullptr;
	const char* ca = confStr(conf ? conf->getTlsCaFile() : nullptr);

	if (server && !cert)
	{
		err = "WireTls: TlsCertificateFile is not set -- the server has no certificate to present";
		return nullptr;
	}

	const char* crl = confStr(conf ? conf->getTlsCrlFile() : nullptr);
	const bool needClientCert = server && conf && conf->getTlsClientCertificateRequired();

	if (needClientCert && !ca)
	{
		err = "WireTls: TlsClientCertificate = Required needs TlsCaFile -- the authorities whose client certificates are accepted";
		return nullptr;
	}

	string id;
	id.printf("%c|%s|%s|%s|%c|%s", server ? 'S' : 'C', cert ? cert : "", key ? key : "", ca ? ca : "",
		needClientCert ? 'R' : 'O', crl ? crl : "");
	string stamp;
	addStamp(stamp, cert);
	addStamp(stamp, key);
	addStamp(stamp, ca);
	addStamp(stamp, crl);

	MutexLockGuard guard(*ctxMutex, FB_FUNCTION);
	SSL_CTX** found = ctxCache->get(id);
	string* builtStamp = ctxStamp->get(id);
	if (found && builtStamp && *builtStamp == stamp)
		return *found;

	if (libCtxErr.hasData())
	{
		err = libCtxErr;
		return nullptr;
	}
	SSL_CTX* ctx = SSL_CTX_new_ex(libCtx, nullptr, server ? TLS_server_method() : TLS_client_method());
	if (!ctx)
	{
		err = sslErrors("WireTls: SSL_CTX_new");
		return nullptr;
	}
	// TLS 1.2 or later only; no compression; no renegotiation; a peer closing without close_notify = end of data
	SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
	SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | SSL_OP_IGNORE_UNEXPECTED_EOF);
	SSL_CTX_set_mode(ctx, SSL_MODE_AUTO_RETRY);
	// approved algorithms only: authenticated encryption (AES-GCM) with
	// ECDHE on the NIST curves P-384 / P-256 -- no CBC, no ChaCha20, no X25519, no static RSA key exchange
	bool ok = SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256") == 1 &&
		SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384") == 1 &&
		SSL_CTX_set1_groups_list(ctx, "P-384:P-256") == 1;
	if (!ok)
		err = sslErrors("WireTls: cipher suites / groups");
	// a missing or unreadable file is named plainly (OpenSSL says only "No such file or directory")
	for (const char* f : {cert, key, ca, crl})
	{
		if (ok && f && access(f, R_OK) != 0)
		{
			err.printf("WireTls: cannot read %s: %s", f, strerror(errno));
			ok = false;
		}
	}
	// The client presents its certificate only when it may authenticate a client (extended key usage). A server's
	// outgoing connections (EXECUTE STATEMENT ON EXTERNAL, replication) read the server's firebird.conf, whose
	// TlsCertificateFile is usually a server-only certificate: presented, every peer would refuse the handshake.
	// No log line: every program on a server host that reads the server's firebird.conf would write one.
	if (ok && cert && !server && !clientUsable(cert))
		cert = key = nullptr;
	if (ok && cert)
	{
		ok = SSL_CTX_use_certificate_chain_file(ctx, cert) == 1 &&
			SSL_CTX_use_PrivateKey_file(ctx, key ? key : cert, SSL_FILETYPE_PEM) == 1 &&
			SSL_CTX_check_private_key(ctx) == 1;
		if (!ok)
			err = sslErrors("WireTls: certificate / key");
	}
	if (ok && ca)
	{
		ok = SSL_CTX_load_verify_locations(ctx, ca, nullptr) == 1;
		if (!ok)
			err = sslErrors("WireTls: TlsCaFile");
		else if (needClientCert)	// server: no certificate from these authorities = no connection
			SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
		else	// client: the server must present a certificate from this CA; server: a client certificate is checked when sent
			SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
	}
	if (ok && crl)
	{
		// every certificate in the peer's chain must have a current CRL from its issuer here (fail closed)
		X509_STORE* store = SSL_CTX_get_cert_store(ctx);
		X509_LOOKUP* lookup = store ? X509_STORE_add_lookup(store, X509_LOOKUP_file()) : nullptr;
		ok = lookup && X509_load_crl_file(lookup, crl, X509_FILETYPE_PEM) > 0 &&
			X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL) == 1;
		if (!ok)
			err = sslErrors("WireTls: TlsCrlFile");
	}
	if (!ok)
	{
		SSL_CTX_free(ctx);
		return nullptr;
	}
	if (found)
		SSL_CTX_free(*found);		// connections still using it keep it alive until they end
	ctxCache->put(id, ctx);
	ctxStamp->put(id, stamp);
	return ctx;
}

// Socket timeouts for the handshake only (the wire protocol does its own waiting); restored afterwards
class HandshakeTimeout
{
public:
	HandshakeTimeout(SOCKET s, unsigned sec)
		: sock(s)
	{
		socklen_t len = sizeof(oldRcv);
		getsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (char*) &oldRcv, &len);
		len = sizeof(oldSnd);
		getsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (char*) &oldSnd, &len);
#ifdef WIN_NT
		DWORD tv = sec * 1000;
#else
		timeval tv;
		tv.tv_sec = sec;
		tv.tv_usec = 0;
#endif
		setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*) &tv, sizeof(tv));
		setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*) &tv, sizeof(tv));
	}
	~HandshakeTimeout()
	{
		setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*) &oldRcv, sizeof(oldRcv));
		setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*) &oldSnd, sizeof(oldSnd));
	}
private:
	SOCKET sock;
#ifdef WIN_NT
	DWORD oldRcv = 0, oldSnd = 0;
#else
	timeval oldRcv = {0, 0}, oldSnd = {0, 0};
#endif
};

Session* finish(SSL* ssl, int rc, const char* what, string& err)
{
	if (rc == 1)
	{
		Session* t = FB_NEW_POOL(*getDefaultMemoryPool()) Session;
		t->ssl = ssl;
		t->sock = (SOCKET) SSL_get_fd(ssl);
		t->closed = false;
		return t;
	}
	const long verify = SSL_get_verify_result(ssl);
	err = sslErrors(what);
	if (verify != X509_V_OK)
	{
		err += "; certificate: ";
		err += X509_verify_cert_error_string(verify);
	}
	SSL_free(ssl);
	return nullptr;
}

} // anonymous namespace

namespace
{
	thread_local string* connectUser = nullptr;
}

void setConnectUser(const char* user)
{
	if (!connectUser)
		connectUser = FB_NEW_POOL(*getDefaultMemoryPool()) string(*getDefaultMemoryPool());
	*connectUser = user ? user : "";
}

const char* getConnectUser()
{
	return connectUser ? connectUser->c_str() : "";
}

Session* clientStart(SOCKET s, const char* verifyName, const Config* conf, unsigned timeoutSec, string& err, const char* user)
{
	initOnce();
	SSL_CTX* ctx = getContext(false, conf, err, user);
	if (!ctx)
		return nullptr;
	SSL* ssl = SSL_new(ctx);
	if (!ssl || !bindSocket(ssl, s))
	{
		err = sslErrors("WireTls: SSL_new");
		if (ssl)
			SSL_free(ssl);
		return nullptr;
	}
	if (verifyName && *verifyName)
	{
		SSL_set_tlsext_host_name(ssl, verifyName);				// SNI
		if (confStr(conf ? conf->getTlsCaFile() : nullptr))
			SSL_set1_host(ssl, verifyName);						// the certificate must name this host
	}
	HandshakeTimeout guard(s, timeoutSec ? timeoutSec : 30);
	return finish(ssl, SSL_connect(ssl), "WireTls: handshake with the server failed", err);
}

FirstByte peekFirst(SOCKET s, unsigned timeoutSec)
{
#ifdef WIN_NT
	WSAPOLLFD pf;
	pf.fd = s;
	pf.events = POLLRDNORM;
	pf.revents = 0;
	const int n = WSAPoll(&pf, 1, (timeoutSec ? timeoutSec : 30) * 1000);
#else
	pollfd pf;
	pf.fd = s;
	pf.events = POLLIN;
	pf.revents = 0;
	int n;
	do {
		n = poll(&pf, 1, (timeoutSec ? timeoutSec : 30) * 1000);
	} while (n < 0 && errno == EINTR);
#endif
	if (n <= 0)
		return FIRST_NONE;
	unsigned char b = 0;
	int r;
	do {
		r = ::recv(s, (char*) &b, 1, MSG_PEEK);
	} while (r < 0 && errno == EINTR);
	if (r != 1)
		return FIRST_NONE;
	return b == TLS_HANDSHAKE_RECORD ? FIRST_TLS : FIRST_PLAIN;
}

Session* serverStart(SOCKET s, const Config* conf, unsigned timeoutSec, string& err)
{
	initOnce();
	SSL_CTX* ctx = getContext(true, conf, err);
	if (!ctx)
		return nullptr;
	SSL* ssl = SSL_new(ctx);
	if (!ssl || !bindSocket(ssl, s))
	{
		err = sslErrors("WireTls: SSL_new");
		if (ssl)
			SSL_free(ssl);
		return nullptr;
	}
	HandshakeTimeout guard(s, timeoutSec ? timeoutSec : 30);
	return finish(ssl, SSL_accept(ssl), "WireTls: handshake with the client failed", err);
}

FirstByte peekNow(SOCKET s)
{
	unsigned char b = 0;
	int r;
#ifdef WIN_NT
	u_long nb = 1;
	ioctlsocket(s, FIONBIO, &nb);
	r = ::recv(s, (char*) &b, 1, MSG_PEEK);
	nb = 0;
	ioctlsocket(s, FIONBIO, &nb);
#else
	do {
		r = ::recv(s, (char*) &b, 1, MSG_PEEK | MSG_DONTWAIT);
	} while (r < 0 && errno == EINTR);
#endif
	if (r != 1)
		return FIRST_NONE;
	return b == TLS_HANDSHAKE_RECORD ? FIRST_TLS : FIRST_PLAIN;
}

Session* serverBegin(SOCKET s, const Config* conf, string& err)
{
	initOnce();
	SSL_CTX* ctx = getContext(true, conf, err);
	if (!ctx)
		return nullptr;
	SSL* ssl = SSL_new(ctx);
	if (!ssl || !bindSocket(ssl, s))
	{
		err = sslErrors("WireTls: SSL_new");
		if (ssl)
			SSL_free(ssl);
		return nullptr;
	}
	SSL_set_accept_state(ssl);
	Session* t = FB_NEW_POOL(*getDefaultMemoryPool()) Session;
	t->ssl = ssl;
	t->sock = s;
	t->closed = false;
	return t;
}

Step serverStep(Session* t, string& err)
{
	MutexLockGuard guard(t->lock, FB_FUNCTION);
	// non-blocking for this call only: OpenSSL reads what has arrived and says what it still needs
#ifdef WIN_NT
	u_long nb = 1;
	ioctlsocket(t->sock, FIONBIO, &nb);
#else
	const int flags = fcntl(t->sock, F_GETFL, 0);
	fcntl(t->sock, F_SETFL, flags | O_NONBLOCK);
#endif
	ERR_clear_error();
	const int rc = SSL_do_handshake(t->ssl);
	const int e = rc == 1 ? SSL_ERROR_NONE : SSL_get_error(t->ssl, rc);
#ifdef WIN_NT
	nb = 0;
	ioctlsocket(t->sock, FIONBIO, &nb);
#else
	fcntl(t->sock, F_SETFL, flags);
#endif
	if (rc == 1)
		return STEP_DONE;
	if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
		return STEP_WAIT;
	const long verify = SSL_get_verify_result(t->ssl);
	err = sslErrors("WireTls: handshake with the client failed");
	if (verify != X509_V_OK)
	{
		err += "; certificate: ";
		err += X509_verify_cert_error_string(verify);
	}
	return STEP_FAILED;
}

int recv(Session* t, void* buffer, int length)
{
	// the wire layer waits with select() before reading, so the socket is normally readable already; when not, wait
	// here WITHOUT the lock so another thread's send (op_cancel) is not held up
	if (!pending(t) && !waitReadable(t->sock))
		return fail(ECONNRESET);

	MutexLockGuard guard(t->lock, FB_FUNCTION);
	if (t->closed)
		return 0;
	ERR_clear_error();
	const int n = SSL_read(t->ssl, buffer, length);
	if (n > 0)
		return n;
	switch (SSL_get_error(t->ssl, n))
	{
	case SSL_ERROR_ZERO_RETURN:
		return 0;
	case SSL_ERROR_WANT_READ:
	case SSL_ERROR_WANT_WRITE:
		return fail(EINTR);			// e.g. a TLS 1.3 session ticket and no data yet: the caller's loop reads again
	case SSL_ERROR_SYSCALL:
		return fail(errno ? errno : ECONNRESET);
	default:
		return fail(EPROTO);
	}
}

int send(Session* t, const void* buffer, int length)
{
	MutexLockGuard guard(t->lock, FB_FUNCTION);
	if (t->closed)
		return fail(EPIPE);
	ERR_clear_error();
	const int n = SSL_write(t->ssl, buffer, length);	// without partial writes: all of it or an error
	if (n > 0)
		return n;
	switch (SSL_get_error(t->ssl, n))
	{
	case SSL_ERROR_WANT_READ:
	case SSL_ERROR_WANT_WRITE:
		return fail(EINTR);
	case SSL_ERROR_SYSCALL:
		return fail(errno ? errno : EPIPE);
	default:
		return fail(EPROTO);
	}
}

bool pending(const Session* t)
{
	// SSL_pending only reads the record buffer: no lock needed for a hint (the reader re-checks under the lock)
	return t && SSL_pending(t->ssl) > 0;
}

string describe(const Session* t)
{
	string s;
	if (t)
		s.printf("%s %s", SSL_get_version(t->ssl), SSL_get_cipher_name(t->ssl));
	return s;
}

bool peerIdentity(const Session* t, string& subject, string& issuer, string& serial, string& user)
{
	subject = issuer = serial = user = "";
	if (!t)
		return false;
	// only a certificate that passed verification against TlsCaFile (the server asks for one only then)
	X509* cert = SSL_get1_peer_certificate(t->ssl);
	if (!cert)
		return false;
	if (SSL_get_verify_result(t->ssl) != X509_V_OK)
	{
		X509_free(cert);
		return false;
	}

	auto nameText = [](const X509_NAME* name, string& out)
	{
		BIO* bio = BIO_new(BIO_s_mem());
		if (!bio)
			return;
		// RFC 2253 ("CN=alice,O=Site"), UTF-8 kept as is
		X509_NAME_print_ex(bio, name, 0, XN_FLAG_RFC2253 & ~ASN1_STRFLGS_ESC_MSB);
		char* data = nullptr;
		const long n = BIO_get_mem_data(bio, &data);
		if (n > 0)
			out.assign(data, n);
		BIO_free(bio);
	};
	nameText(X509_get_subject_name(cert), subject);
	nameText(X509_get_issuer_name(cert), issuer);

	BIGNUM* bn = ASN1_INTEGER_to_BN(X509_get0_serialNumber(cert), nullptr);
	if (bn)
	{
		char* hex = BN_bn2hex(bn);
		if (hex)
		{
			serial = hex;
			OPENSSL_free(hex);
		}
		BN_free(bn);
	}

	// the login a certificate stands for: its subject's (last) Common Name
	const X509_NAME* sn = X509_get_subject_name(cert);
	const int i = X509_NAME_get_index_by_NID(sn, NID_commonName, -1);
	int last = i;
	for (int j = i; j >= 0; j = X509_NAME_get_index_by_NID(sn, NID_commonName, j))
		last = j;
	if (last >= 0)
	{
		unsigned char* utf8 = nullptr;
		const int n = ASN1_STRING_to_UTF8(&utf8, X509_NAME_ENTRY_get_data(X509_NAME_get_entry(sn, last)));
		if (n > 0)
			user.assign((const char*) utf8, n);
		if (utf8)
			OPENSSL_free(utf8);
	}

	X509_free(cert);
	return true;
}

void notifyClose(Session* t)
{
	if (!t)
		return;
	MutexLockGuard guard(t->lock, FB_FUNCTION);
	if (t->closed)
		return;
	t->closed = true;
	SSL_shutdown(t->ssl);		// close_notify, not waiting for the peer's
}

void release(Session*& t)
{
	if (!t)
		return;
	SSL_free(t->ssl);			// no write: the socket is closed already
	delete t;
	t = nullptr;
}

} // namespace WireTls
