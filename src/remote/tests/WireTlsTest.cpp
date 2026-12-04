/*
 *	PROGRAM:	Firebird remote protocol
 *	MODULE:		WireTlsTest.cpp
 *	DESCRIPTION:	Unit tests of the TLS layer under the wire protocol (remote/wire_tls.cpp)
 *
 *  The contents of this file are subject to the Initial
 *  Developer's Public License Version 1.0 (the "License");
 *  you may not use this file except in compliance with the
 *  License. You may obtain a copy of the License at
 *  http://www.ibphoenix.com/main.nfs?a=ibphoenix&page=ibp_idpl.
 *
 *  Software distributed under the License is distributed AS IS,
 *  WITHOUT WARRANTY OF ANY KIND, either express or implied.
 *  See the License for the specific language governing rights
 *  and limitations under the License.
 *
 *  All Rights Reserved.
 *  Contributor(s): ______________________________________.
 *
 *  Every test runs a client and a server session in one process over a socketpair, with a small PKI made in
 *  memory at start-up (no files from the source tree, no network): an EC P-256 certificate authority, a server
 *  certificate for "localhost" (serverAuth), a user certificate for "alice" (clientAuth) and a second, untrusted
 *  authority.
 */

#ifndef WIN_NT	// the socketpair harness is POSIX; the TLS code itself is shared with Windows

#include "firebird.h"
#include "boost/test/unit_test.hpp"
#include "../remote/wire_tls.h"
#include "../common/config/config.h"
#include "../common/config/config_file.h"

#include <openssl/evp.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>

#include <sys/types.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <thread>
#include <string>

using namespace Firebird;

namespace {

// ---- a throw-away PKI ----------------------------------------------------------------------------------------

struct Issued
{
	EVP_PKEY* key = nullptr;
	X509* cert = nullptr;
};

EVP_PKEY* newKey()
{
	return EVP_EC_gen("P-256");
}

void addExt(X509* cert, X509* issuer, int nid, const char* value)
{
	X509V3_CTX ctx;
	X509V3_set_ctx_nodb(&ctx);
	X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
	X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
	BOOST_REQUIRE(ext);
	X509_add_ext(cert, ext, -1);
	X509_EXTENSION_free(ext);
}

// issuer == nullptr: self-signed authority
Issued issue(const char* cn, const Issued* issuer, long serial, const char* eku, const char* san)
{
	Issued r;
	r.key = newKey();
	BOOST_REQUIRE(r.key);
	r.cert = X509_new();
	X509_set_version(r.cert, 2);
	ASN1_INTEGER_set(X509_get_serialNumber(r.cert), serial);
	X509_gmtime_adj(X509_getm_notBefore(r.cert), -3600);
	X509_gmtime_adj(X509_getm_notAfter(r.cert), 86400L);
	X509_set_pubkey(r.cert, r.key);
	X509_NAME* name = X509_get_subject_name(r.cert);
	X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC, (const unsigned char*) "WireTls test", -1, -1, 0);
	X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char*) cn, -1, -1, 0);
	X509* signerCert = issuer ? issuer->cert : r.cert;
	X509_set_issuer_name(r.cert, X509_get_subject_name(signerCert));
	if (!issuer)
	{
		addExt(r.cert, r.cert, NID_basic_constraints, "critical,CA:TRUE");
		addExt(r.cert, r.cert, NID_key_usage, "critical,keyCertSign,cRLSign");
	}
	else
	{
		addExt(r.cert, signerCert, NID_basic_constraints, "critical,CA:FALSE");
		addExt(r.cert, signerCert, NID_key_usage, "critical,digitalSignature");
		addExt(r.cert, signerCert, NID_ext_key_usage, eku);
		if (san)
			addExt(r.cert, signerCert, NID_subject_alt_name, san);
	}
	BOOST_REQUIRE(X509_sign(r.cert, issuer ? issuer->key : r.key, EVP_sha256()) > 0);
	return r;
}

void writeCert(const std::string& path, X509* cert)
{
	FILE* f = fopen(path.c_str(), "w");
	BOOST_REQUIRE(f);
	PEM_write_X509(f, cert);
	fclose(f);
}

void writeKey(const std::string& path, EVP_PKEY* key)
{
	FILE* f = fopen(path.c_str(), "w");
	BOOST_REQUIRE(f);
	PEM_write_PrivateKey(f, key, nullptr, nullptr, 0, nullptr, nullptr);
	fclose(f);
}

struct Pki
{
	std::string dir;

	Pki()
	{
		char tmpl[] = "/tmp/wiretls_test_XXXXXX";
		BOOST_REQUIRE(mkdtemp(tmpl));
		dir = tmpl;
		// the TLS layer looks for its OpenSSL configuration under the Firebird root; common_test has no master
		// interface to ask, so the root is this empty directory: the default OpenSSL library context is used
		Config::setRootDirectoryFromCommandLine(PathName(dir.c_str()));

		Issued ca = issue("Test CA", nullptr, 1, nullptr, nullptr);
		Issued other = issue("Other CA", nullptr, 2, nullptr, nullptr);
		Issued server = issue("localhost", &ca, 10, "serverAuth", "DNS:localhost");
		Issued alice = issue("alice", &ca, 11, "clientAuth", nullptr);
		Issued stranger = issue("alice", &other, 12, "clientAuth", nullptr);

		writeCert(path("ca.pem"), ca.cert);
		writeCert(path("other.pem"), other.cert);
		writeCert(path("server.pem"), server.cert);
		writeKey(path("server.key"), server.key);
		writeCert(path("alice.pem"), alice.cert);		// also the %u = "alice" file
		writeKey(path("alice.key"), alice.key);
		writeCert(path("stranger.pem"), stranger.cert);
		writeKey(path("stranger.key"), stranger.key);

		for (Issued* i : {&ca, &other, &server, &alice, &stranger})
		{
			X509_free(i->cert);
			EVP_PKEY_free(i->key);
		}
	}

	~Pki()
	{
		const std::string cmd = "rm -rf '" + dir + "'";
		if (system(cmd.c_str()) != 0)
			fprintf(stderr, "WireTlsTest: could not remove %s\n", dir.c_str());
	}

	std::string path(const char* name) const
	{
		return dir + "/" + name;
	}
};

const Pki& pki()
{
	static Pki instance;
	return instance;
}

// ---- configuration from text, as firebird.conf would give it -------------------------------------------------

RefPtr<const Config> makeConfig(const std::string& text)
{
	ConfigFile file(ConfigFile::USE_TEXT, text.c_str());
	return RefPtr<const Config>(FB_NEW Config(file));
}

std::string serverConf(const char* extra = "")
{
	return "WireTls = Required\n"
		"TlsCertificateFile = " + pki().path("server.pem") + "\n"
		"TlsKeyFile = " + pki().path("server.key") + "\n" + extra;
}

// ---- one client + one server session over a socketpair -------------------------------------------------------

struct TlsPair
{
	WireTls::Session* client = nullptr;
	WireTls::Session* server = nullptr;
	string clientErr, serverErr;
	int fd[2] = {-1, -1};

	TlsPair(const std::string& srvText, const std::string& cliText, const char* verifyName = "localhost",
		const char* user = nullptr)
	{
		BOOST_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
		RefPtr<const Config> sc = makeConfig(srvText);
		RefPtr<const Config> cc = makeConfig(cliText);

		std::thread srv([&] { server = WireTls::serverStart(fd[1], sc, 10, serverErr); });
		client = WireTls::clientStart(fd[0], verifyName, cc, 10, clientErr, user);
		if (!client)
			shutdown(fd[0], SHUT_RDWR);			// the server must not wait for a client that gave up
		srv.join();
	}

	~TlsPair()
	{
		WireTls::release(client);
		WireTls::release(server);
		for (int f : fd)
		{
			if (f >= 0)
				close(f);
		}
	}

	bool connected() const
	{
		return client && server;
	}
};

} // namespace


BOOST_AUTO_TEST_SUITE(RemoteSuite)
BOOST_AUTO_TEST_SUITE(WireTlsSuite)

// the server tells a TLS client from a plain one by the first byte
BOOST_AUTO_TEST_CASE(FirstByteTest)
{
	int fd[2];
	BOOST_REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);

	const unsigned char clientHello = 0x16;
	BOOST_REQUIRE(write(fd[0], &clientHello, 1) == 1);
	BOOST_CHECK_EQUAL(WireTls::peekFirst(fd[1], 2), WireTls::FIRST_TLS);
	BOOST_CHECK_EQUAL(WireTls::peekFirst(fd[1], 2), WireTls::FIRST_TLS);	// a peek consumes nothing

	unsigned char b;
	BOOST_REQUIRE(read(fd[1], &b, 1) == 1);
	const unsigned char opConnect[4] = {0, 0, 0, 1};
	BOOST_REQUIRE(write(fd[0], opConnect, sizeof(opConnect)) == sizeof(opConnect));
	BOOST_CHECK_EQUAL(WireTls::peekFirst(fd[1], 2), WireTls::FIRST_PLAIN);

	unsigned char buf[4];
	BOOST_REQUIRE(read(fd[1], buf, sizeof(buf)) == sizeof(buf));
	close(fd[0]);
	BOOST_CHECK_EQUAL(WireTls::peekFirst(fd[1], 2), WireTls::FIRST_NONE);	// peer gone
	close(fd[1]);
}

// handshake, then data both ways
BOOST_AUTO_TEST_CASE(HandshakeAndDataTest)
{
	TlsPair p(serverConf(), "WireTls = Required\nTlsCaFile = " + pki().path("ca.pem") + "\n");
	BOOST_REQUIRE_MESSAGE(p.connected(), "client: " << p.clientErr.c_str() << " server: " << p.serverErr.c_str());

	const char ping[] = "op_connect";
	BOOST_REQUIRE_EQUAL(WireTls::send(p.client, ping, sizeof(ping)), (int) sizeof(ping));
	char buf[64] = {0};
	BOOST_REQUIRE_EQUAL(WireTls::recv(p.server, buf, sizeof(buf)), (int) sizeof(ping));
	BOOST_CHECK_EQUAL(buf, ping);
	BOOST_CHECK(!WireTls::pending(p.server));

	const char pong[] = "op_accept";
	BOOST_REQUIRE_EQUAL(WireTls::send(p.server, pong, sizeof(pong)), (int) sizeof(pong));
	memset(buf, 0, sizeof(buf));
	BOOST_REQUIRE_EQUAL(WireTls::recv(p.client, buf, sizeof(buf)), (int) sizeof(pong));
	BOOST_CHECK_EQUAL(buf, pong);

	BOOST_CHECK(!WireTls::describe(p.client).isEmpty());				// protocol + cipher, for the logs
	string subject, issuer, serial, user;
	BOOST_CHECK(!WireTls::peerIdentity(p.server, subject, issuer, serial, user));	// no client certificate
}

// a client with TlsCaFile verifies the server's certificate and its host name
BOOST_AUTO_TEST_CASE(ServerVerificationTest)
{
	{
		TlsPair p(serverConf(), "WireTls = Required\nTlsCaFile = " + pki().path("ca.pem") + "\n", "otherhost");
		BOOST_CHECK(!p.client);
		BOOST_CHECK(!p.clientErr.isEmpty());
	}
	{
		TlsPair p(serverConf(), "WireTls = Required\nTlsCaFile = " + pki().path("other.pem") + "\n");
		BOOST_CHECK(!p.client);
		BOOST_CHECK(!p.clientErr.isEmpty());
	}
	{
		// without TlsCaFile the connection is encrypted, the server is not verified
		TlsPair p(serverConf(), "WireTls = Required\n", "otherhost");
		BOOST_CHECK(p.connected());
	}
}

// TlsClientCertificate = Required: no certificate, or one from an untrusted authority, is refused
BOOST_AUTO_TEST_CASE(ClientCertificateRequiredTest)
{
	const std::string srv = serverConf(("TlsCaFile = " + pki().path("ca.pem") +
		"\nTlsClientCertificate = Required\n").c_str());
	const std::string cliBase = "WireTls = Required\nTlsCaFile = " + pki().path("ca.pem") + "\n";
	{
		TlsPair p(srv, cliBase);
		BOOST_CHECK(!p.connected());
	}
	{
		TlsPair p(srv, cliBase + "TlsCertificateFile = " + pki().path("stranger.pem") +
			"\nTlsKeyFile = " + pki().path("stranger.key") + "\n");
		BOOST_CHECK(!p.connected());
	}
	{
		TlsPair p(srv, cliBase + "TlsCertificateFile = " + pki().path("alice.pem") +
			"\nTlsKeyFile = " + pki().path("alice.key") + "\n");
		BOOST_REQUIRE_MESSAGE(p.connected(), "client: " << p.clientErr.c_str() << " server: " << p.serverErr.c_str());
		string subject, issuer, serial, user;
		BOOST_REQUIRE(WireTls::peerIdentity(p.server, subject, issuer, serial, user));
		BOOST_CHECK_EQUAL(user.c_str(), "alice");
		BOOST_CHECK(subject.find("CN=alice") != string::npos);
		BOOST_CHECK(issuer.find("CN=Test CA") != string::npos);
		BOOST_CHECK(!serial.isEmpty());
	}
}

// %u in a client TlsCertificateFile / TlsKeyFile is the login in lower case
BOOST_AUTO_TEST_CASE(PerLoginCertificateTest)
{
	const std::string srv = serverConf(("TlsCaFile = " + pki().path("ca.pem") +
		"\nTlsClientCertificate = Required\n").c_str());
	const std::string cli = "WireTls = Required\nTlsCaFile = " + pki().path("ca.pem") +
		"\nTlsCertificateFile = " + pki().dir + "/%u.pem\nTlsKeyFile = " + pki().dir + "/%u.key\n";

	TlsPair p(srv, cli, "localhost", "ALICE");
	BOOST_REQUIRE_MESSAGE(p.connected(), "client: " << p.clientErr.c_str() << " server: " << p.serverErr.c_str());
	string subject, issuer, serial, user;
	BOOST_REQUIRE(WireTls::peerIdentity(p.server, subject, issuer, serial, user));
	BOOST_CHECK_EQUAL(user.c_str(), "alice");
}

// a client never presents a certificate that may not authenticate a client (a server reading its own firebird.conf
// for EXECUTE STATEMENT ON EXTERNAL): the connection works, without a client certificate
BOOST_AUTO_TEST_CASE(ServerOnlyCertificateNotPresentedTest)
{
	const std::string srv = serverConf(("TlsCaFile = " + pki().path("ca.pem") + "\n").c_str());
	TlsPair p(srv, serverConf(("TlsCaFile = " + pki().path("ca.pem") + "\n").c_str()));
	BOOST_REQUIRE_MESSAGE(p.connected(), "client: " << p.clientErr.c_str() << " server: " << p.serverErr.c_str());
	string subject, issuer, serial, user;
	BOOST_CHECK(!WireTls::peerIdentity(p.server, subject, issuer, serial, user));
}

BOOST_AUTO_TEST_SUITE_END()	// WireTlsSuite
BOOST_AUTO_TEST_SUITE_END()	// RemoteSuite

#endif // WIN_NT
